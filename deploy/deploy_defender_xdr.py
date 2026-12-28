"""Deploy Microsoft Defender XDR custom detection rules via Microsoft Graph with least privilege.

Official Microsoft Graph API references:
- https://learn.microsoft.com/en-us/graph/api/resources/security-detectionrule
- https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules

Least-privilege permissions:
- Read-only planning (`--dry-run`): `CustomDetection.Read.All`
- Creating/updating rules: `CustomDetection.ReadWrite.All`

Safety defaults:
- Supports `--dry-run` (read-only plan; makes zero write calls).
- Keeps `status` set to `disabled` on deployed rules unless `--enable` is passed.
- Never embeds secrets or real tenant IDs; pass an access token via `GRAPH_ACCESS_TOKEN`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GRAPH_DETECTION_RULES_URL = "https://graph.microsoft.com/v1.0/security/rules/detectionRules"
REQUIRED_PERMISSION_READ = "CustomDetection.Read.All"
REQUIRED_PERMISSION_WRITE = "CustomDetection.ReadWrite.All"
MAX_ATTEMPTS = 4
MAX_RETRY_WAIT_SECONDS = 60


@dataclass
class DeploySummary:
    created: list[str]
    updated: list[str]
    skipped: list[str]
    planned: list[str]
    failed: list[str] = field(default_factory=list)


HttpCallable = Callable[[str, str, dict[str, str], dict[str, Any] | None], dict[str, Any]]


def default_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a JSON HTTP request against Microsoft Graph."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            # Graph throttles bulk writes, and says how long to wait.
            if exc.code == 429 and attempt < MAX_ATTEMPTS:
                retry_after = exc.headers.get("Retry-After") or ""
                wait = int(retry_after) if retry_after.isdigit() else 2**attempt
                time.sleep(min(wait, MAX_RETRY_WAIT_SECONDS))
                continue
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Graph API {method} {url} failed ({exc.code}): {detail}") from exc
    raise AssertionError("unreachable")


def list_existing_rules(token: str, http_fn: HttpCallable) -> dict[str, dict[str, Any]]:
    """Fetch existing custom detection rules keyed by id and displayName (read-only)."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    existing: dict[str, dict[str, Any]] = {}
    url: str | None = GRAPH_DETECTION_RULES_URL
    while url:
        resp = http_fn("GET", url, headers, None)
        for rule in resp.get("value", []):
            for key in (rule.get("displayName"), rule.get("id")):
                if isinstance(key, str):
                    existing[key] = rule
        next_link = resp.get("@odata.nextLink")
        url = str(next_link) if next_link else None
    return existing


def load_xdr_rule_payloads(
    rules_dir: Path, enable_rules: bool = False, include: str = "*"
) -> list[dict[str, Any]]:
    """Load rendered Defender XDR JSON rule files, enforcing safe enabled state."""
    payloads: list[dict[str, Any]] = []
    for path in sorted(rules_dir.glob(f"{include}.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["status"] = "enabled" if enable_rules else "disabled"
        payloads.append(payload)
    return payloads


def deploy_rules(
    rules_dir: Path,
    token: str | None,
    dry_run: bool = True,
    update_existing: bool = False,
    enable_rules: bool = False,
    http_fn: HttpCallable = default_http_request,
    include: str = "*",
) -> DeploySummary:
    """Create or update Defender XDR custom detection rules idempotently via Graph.

    A rule the service rejects, for example because the tenant lacks a table, is recorded in
    `failed` and does not stop the rest of the import.
    """
    payloads = load_xdr_rule_payloads(rules_dir, enable_rules=enable_rules, include=include)
    existing: dict[str, dict[str, Any]] = {}
    if token:
        existing = list_existing_rules(token, http_fn=http_fn)

    summary = DeploySummary(created=[], updated=[], skipped=[], planned=[])
    write_headers = {
        "Authorization": f"Bearer {token or ''}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    for payload in payloads:
        name = payload["displayName"]
        match = existing.get(payload["id"]) or existing.get(name)
        if match and not update_existing:
            summary.skipped.append(name)
            continue
        if dry_run:
            summary.planned.append(
                f"UPDATE {name} (id={match.get('id')})" if match else f"CREATE {name}"
            )
            continue
        if not token:
            raise RuntimeError("GRAPH_ACCESS_TOKEN is required when not using --dry-run")
        try:
            if match:
                patch_url = f"{GRAPH_DETECTION_RULES_URL}/{match.get('id')}"
                body = {key: value for key, value in payload.items() if key != "id"}
                http_fn("PATCH", patch_url, write_headers, body)
                summary.updated.append(name)
            else:
                http_fn("POST", GRAPH_DETECTION_RULES_URL, write_headers, payload)
                summary.created.append(name)
        except RuntimeError as exc:
            summary.failed.append(f"{name}: {exc}")

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Deploy rendered Microsoft Defender XDR custom detection rules via Microsoft Graph "
            f"(least-privilege scope: {REQUIRED_PERMISSION_WRITE})."
        )
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("detections/defender-xdr"),
        help="Directory containing rendered Defender XDR JSON payloads.",
    )
    parser.add_argument(
        "--include",
        default="*",
        help="Only deploy rule files whose name matches this glob, for example 'soc_endpoint_*'.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Apply changes to Microsoft Graph "
            "(omitting this flag runs in read-only dry-run mode)."
        ),
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update existing custom detection rules matching displayName via PATCH.",
    )
    parser.add_argument(
        "--enable",
        action="store_true",
        help="Enable rules immediately on deploy (default: deploy disabled for safe tuning).",
    )
    args = parser.parse_args(argv)

    dry_run = not args.apply
    token = os.environ.get("GRAPH_ACCESS_TOKEN")
    if not dry_run and not token:
        print(
            "Error: set GRAPH_ACCESS_TOKEN with least-privilege permission "
            f"{REQUIRED_PERMISSION_WRITE} before running with --apply.",
            file=sys.stderr,
        )
        return 2

    summary = deploy_rules(
        rules_dir=args.rules_dir,
        token=token,
        dry_run=dry_run,
        update_existing=args.update,
        enable_rules=args.enable,
        include=args.include,
    )
    print(
        json.dumps(
            {
                "mode": "dry-run" if dry_run else "apply",
                "required_permission": (
                    REQUIRED_PERMISSION_READ if dry_run else REQUIRED_PERMISSION_WRITE
                ),
                "created": summary.created,
                "updated": summary.updated,
                "skipped": summary.skipped,
                "planned": summary.planned,
                "failed": summary.failed,
            },
            indent=2,
        )
    )
    return 1 if summary.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
