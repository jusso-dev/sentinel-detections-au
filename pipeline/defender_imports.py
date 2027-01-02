"""Build offline Defender portal import files from the reviewed render outputs."""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
from collections import defaultdict
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from pipeline.checks.kql import strip_kql_comments_and_strings
from pipeline.render import _output_columns

BATCH_SIZE = 50
# This alertRules API includes subTechniques. Older stable schemas omit them.
ANALYTICS_API = "2025-10-01-preview"
IDENTIFIERS = {
    "hosts": ("deviceIdColumn", "nameColumn"),
    "accounts": ("aadUserIdColumn", "sidColumn", "upnColumn", "nameColumn"),
    "files": ("sha256Column", "sha1Column", "nameColumn"),
    "ips": ("addressColumn",),
    "urls": ("addressColumn",),
    "mailboxes": ("primaryAddressColumn",),
}


def pack_name(slug: str) -> str:
    prefix, _, rest = slug.partition("_")
    if prefix == "soc":
        return rest.split("_")[0]
    return {"agentid": "agentid", "ai": "ai-attack", "workload": "workload"}.get(
        prefix, "advisories"
    )


def native_candidate(rule: dict) -> dict | None:
    """Require event evidence in the final projection of the current XDR render format."""
    query = rule["queryCondition"]["queryText"]
    columns = set(_output_columns(query))
    required = {"Timestamp", "ReportId"}
    sanitized, _ = strip_kql_comments_and_strings(query)
    if re.search(r"\bDevice\w*Events\b", sanitized):
        required.add("DeviceId")
    if not required <= columns:
        return None

    alert = rule["detectionAction"]["alertTemplate"]
    mappings = {}
    for group, entries in alert["entityMappings"].items():
        # Mail messages and registry values need compound keys in the extension.
        # Keep the impacted mailbox, account or device instead.
        if group in {"mailMessages", "registryValues"}:
            continue
        entry = entries[0]
        key = next(k for k in IDENTIFIERS[group] if k in entry)
        if entry[key] not in columns:
            raise ValueError(f"Missing {entry[key]} in {rule['id']}")
        mappings[group] = [{"id": group, key: entry[key]}]
    if not mappings.keys() & {"hosts", "accounts", "mailboxes"}:
        if "SenderFromAddress" not in columns:
            raise ValueError(f"No impacted asset for {rule['id']}")
        mappings["mailboxes"] = [{"id": "mailboxes", "primaryAddressColumn": "SenderFromAddress"}]
    return {
        "id": rule["id"],
        "displayName": rule["displayName"],
        "schedule": rule["schedule"],
        "queryCondition": rule["queryCondition"],
        "detectionAction": {
            "alertTemplate": {
                **alert,
                "tactics": alert["tactics"][:1],
                "entityMappings": mappings,
            }
        },
    }


def build_imports(root: Path, output: Path, selected: set[str] | None = None) -> None:
    """Write a new archive so a smaller rebuild never retains old rules."""
    rendered = root / "detections"
    paths = {p.stem: p for p in sorted((rendered / "sentinel/arm").glob("*.json"))}
    if not paths or (selected and selected - paths.keys()):
        raise ValueError("Missing ARM rules or unknown selection. Check the rendered file names.")
    batches = defaultdict(list)
    native = defaultdict(list)
    index = io.StringIO()
    writer = csv.writer(index)
    writer.writerow(["rule", "id", "display_name", "analytics", "repositories", "native_review"])
    for slug, path in paths.items():
        if selected and slug not in selected:
            continue
        template = json.loads(path.read_text())
        (resource,) = template["resources"]
        resource["apiVersion"] = ANALYTICS_API
        props = resource["properties"]
        props["enabled"] = False
        rule_id = resource["name"].split("/")[-1].split("'")[0]
        xdr = rendered / "defender-xdr" / path.name
        candidate = None
        if xdr.exists():
            source = json.loads(xdr.read_text())
            if source["id"] != rule_id:
                raise ValueError(f"Different Analytics and XDR IDs for {slug}")
            candidate = native_candidate(source)

        family = pack_name(slug)
        destination = ""
        reason = "Review event columns" if xdr.exists() else "No XDR definition"
        if candidate:
            native[family].append(candidate)
            destination = f"repositories/{family}.bicep"
            reason = "Lab validation required"
        group = f"{family}-{'dual' if candidate else 'workspace'}"
        batches[group].append(template)
        number = (len(batches[group]) - 1) // BATCH_SIZE + 1
        filename = f"analytics/{group}-{number:02}.json"
        writer.writerow([slug, rule_id, props["displayName"], filename, destination, reason])

    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        archive.write(root / "deploy/defender-imports.md", "README.md")
        archive.writestr("rules.csv", index.getvalue())
        for group, templates in batches.items():
            for start in range(0, len(templates), BATCH_SIZE):
                chunk = templates[start : start + BATCH_SIZE]
                resources = [item["resources"][0] for item in chunk]
                body = {**chunk[0], "resources": resources}
                filename = f"analytics/{group}-{start // BATCH_SIZE + 1:02}.json"
                archive.writestr(filename, json.dumps(body, indent=2) + "\n")
        if native:
            archive.write(root / "bicepconfig.json", "bicepconfig.json")
            bicep = (root / "pipeline/custom-detections.bicep.in").read_text()
            for family, definitions in native.items():
                archive.writestr(f"repositories/{family}.bicep", bicep.replace("__PACK__", family))
                archive.writestr(f"data/{family}.json", json.dumps(definitions, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule", action="append", help="Rule file stem. Repeat to select several.")
    parser.add_argument("--output", type=Path, default=Path("dist/defender-imports.zip"))
    args = parser.parse_args()
    build_imports(Path.cwd(), args.output, set(args.rule or []))
    print(f"Created {args.output}")


if __name__ == "__main__":
    main()
