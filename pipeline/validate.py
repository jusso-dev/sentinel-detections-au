"""Repository validation CLI.

Runs:
1. Style checks (Australian English hygiene, no em dashes, no emojis, no secrets).
2. JSON Schema checks for advisories, detection rules and hunting queries.
3. MITRE ATT&CK Enterprise matrix and ASD ISM control validation.
4. Static KQL syntax, RE2 regex, output column and Defender XDR requirement checks.
5. Schedule, entity-mapping, table, Drover manifest and advisory cross-reference checks.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from pathlib import Path
from typing import Any

from pipeline.checks.attack import load_attack_matrix, validate_attack_references
from pipeline.checks.kql import _output_columns, strip_kql_comments_and_strings, validate_kql
from pipeline.checks.schemas import load_schema, load_yaml_file, validate_against_schema
from pipeline.checks.style import check_repo_style
from pipeline.render import (
    ATTACK_V20_TO_V18,
    SENTINEL_MAX_ATTACK_TECHNIQUE,
    XDR_FREQUENCIES,
    XDR_PERIOD_TO_FREQUENCY,
    _to_sentinel_query,
)

_ISO_DURATION_RE = re.compile(r"^P(?:(\d+)D|T(\d+)([HM]))$")
_SENTINEL_MIN_MINUTES = 5
_SENTINEL_MAX_MINUTES = 14 * 24 * 60


def iter_yaml_files(directory: Path) -> list[Path]:
    """Return all .yml/.yaml files in a directory sorted by path."""
    if not directory.exists():
        return []
    files = list(directory.rglob("*.yml")) + list(directory.rglob("*.yaml"))
    return sorted(f for f in files if f.is_file())


def _parse_iso_duration_minutes(value: str) -> int | None:
    """Convert an ISO 8601 duration (P<n>D, PT<n>H, PT<n>M) into minutes."""
    match = _ISO_DURATION_RE.fullmatch(value)
    if not match:
        return None
    if match.group(1) is not None:
        return int(match.group(1)) * 24 * 60
    amount = int(match.group(2))
    unit = match.group(3)
    return amount * 60 if unit == "H" else amount


def _validate_ism_controls(
    controls: list[str] | None, known_isms: set[str] | None, context: str
) -> list[str]:
    if known_isms is None:
        return []
    errors: list[str] = []
    for ctrl in controls or []:
        if ctrl not in known_isms:
            errors.append(
                f"{context}: ISM control '{ctrl}' is missing from mappings/ism-controls.yaml"
            )
    return errors


def _validate_tables_in_query(
    tables: list[str] | None, query: str, context: str
) -> list[str]:
    sanitized, _ = strip_kql_comments_and_strings(query)
    errors: list[str] = []
    for table in tables or []:
        if not re.search(rf"\b{re.escape(table)}\b", sanitized):
            errors.append(
                f"{context}: declared table '{table}' is not referenced in KQL query"
            )
    return errors


def _validate_detection_semantics(data: dict[str, Any], context: str) -> list[str]:
    """Validate Sentinel/Defender XDR schedule, entity mappings and projected columns."""
    errors: list[str] = []
    targets = set(data.get("targets") or [])
    freq_str = data.get("query_frequency")
    period_str = data.get("query_period")
    if isinstance(freq_str, str) and isinstance(period_str, str):
        freq_min = _parse_iso_duration_minutes(freq_str)
        period_min = _parse_iso_duration_minutes(period_str)
        if freq_min is not None and period_min is not None:
            if period_min < freq_min:
                errors.append(
                    f"{context}: query_period ({period_str}) must be greater than or equal to "
                    f"query_frequency ({freq_str})"
                )
            if "sentinel" in targets:
                if not (_SENTINEL_MIN_MINUTES <= freq_min <= _SENTINEL_MAX_MINUTES):
                    errors.append(
                        f"{context}: Sentinel query_frequency ({freq_str}) must be between "
                        "PT5M and P14D"
                    )
                if not (_SENTINEL_MIN_MINUTES <= period_min <= _SENTINEL_MAX_MINUTES):
                    errors.append(
                        f"{context}: Sentinel query_period ({period_str}) must be between "
                        "PT5M and P14D"
                    )
        if "defender_xdr" in targets:
            xdr_cfg = data.get("defender_xdr") or {}
            xdr_freq = XDR_PERIOD_TO_FREQUENCY.get(xdr_cfg.get("period", ""), freq_str)
            if xdr_freq not in XDR_FREQUENCIES:
                errors.append(
                    f"{context}: Defender XDR schedule frequency ({xdr_freq}) must be one of "
                    f"{', '.join(sorted(XDR_FREQUENCIES))}"
                )

    if targets & {"sentinel", "defender_xdr"}:
        for tech in data.get("techniques") or []:
            if isinstance(tech, str):
                mapped = ATTACK_V20_TO_V18.get(tech, tech)
                if (
                    len(mapped) >= 5
                    and mapped[0] == "T"
                    and mapped[1:5].isdigit()
                    and int(mapped[1:5]) > SENTINEL_MAX_ATTACK_TECHNIQUE
                ):
                    errors.append(
                        f"{context}: ATT&CK technique '{tech}' exceeds Sentinel/XDR ceiling "
                        f"T{SENTINEL_MAX_ATTACK_TECHNIQUE} and must be mapped in "
                        "ATTACK_V20_TO_V18"
                    )

    for mapping in data.get("entity_mappings") or []:
        seen_idents: set[str] = set()
        etype = mapping.get("entity_type", "unknown")
        for field in mapping.get("field_mappings") or []:
            ident = field.get("identifier")
            if isinstance(ident, str):
                if ident in seen_idents:
                    errors.append(
                        f"{context}: duplicate identifier '{ident}' in {etype} entity mapping"
                    )
                seen_idents.add(ident)

    query = data.get("query", "")
    raw_cols = set(_output_columns(query))
    if raw_cols:
        sentinel_cols = (
            set(_output_columns(_to_sentinel_query(query)))
            if "sentinel" in targets
            else raw_cols
        )
        for mapping in data.get("entity_mappings") or []:
            for field in mapping.get("field_mappings") or []:
                col = field.get("column_name")
                if isinstance(col, str) and col not in sentinel_cols:
                    errors.append(
                        f"{context}: entity mapping column '{col}' is not projected by KQL query"
                    )
        for detail, col in (data.get("custom_details") or {}).items():
            if isinstance(col, str) and col not in sentinel_cols:
                errors.append(
                    f"{context}: custom detail '{detail}' column '{col}' is not projected by "
                    "KQL query"
                )
        if "defender_xdr" in targets:
            xdr_cfg = data.get("defender_xdr") or {}
            for asset in xdr_cfg.get("impacted_assets") or []:
                col = asset.get("column")
                if isinstance(col, str) and col not in raw_cols:
                    errors.append(
                        f"{context}: defender_xdr impacted_assets column '{col}' is not projected "
                        "by KQL query"
                    )

    return errors


def _validate_drover_coverage(repo_root: Path, sentinel_slugs: list[str]) -> list[str]:
    drover_path = repo_root / "drover.yaml"
    if not drover_path.exists() or not sentinel_slugs:
        return []
    drover_data, load_err = load_yaml_file(drover_path)
    if load_err or drover_data is None:
        return [load_err or "drover.yaml: empty manifest"]
    patterns = [
        str(p).removeprefix("./")
        for p in (drover_data.get("analyticRules") or [])
        if isinstance(p, str)
    ]
    errors: list[str] = []
    for slug in sentinel_slugs:
        rendered_rel = f"detections/sentinel/yaml/{slug}.yaml"
        if not any(fnmatch.fnmatch(rendered_rel, pat) for pat in patterns):
            errors.append(
                f"drover.yaml: rendered Sentinel rule '{rendered_rel}' is not matched by any "
                "analyticRules glob"
            )
    return errors


def validate_repository(repo_root: Path) -> list[str]:
    """Run all validation checks across the repository and return any errors."""
    errors: list[str] = []

    # 1. Style checks
    errors.extend(check_repo_style(repo_root))

    # 2. Load ATT&CK Enterprise matrix and optional ISM catalogue
    matrix_path = repo_root / "mappings" / "mitre-attack-enterprise.json"
    if not matrix_path.exists():
        errors.append("mappings/mitre-attack-enterprise.json is missing")
        return errors
    matrix = load_attack_matrix(matrix_path)

    known_isms: set[str] | None = None
    ism_path = repo_root / "mappings" / "ism-controls.yaml"
    if ism_path.exists():
        ism_data, ism_err = load_yaml_file(ism_path)
        if ism_err:
            errors.append(ism_err)
        elif ism_data is not None:
            known_isms = set((ism_data.get("controls") or {}).keys())

    seen_content_ids: set[str] = set()
    content_adv_refs: dict[str, set[str]] = {}
    known_content_paths: set[str] = set()
    sentinel_slugs: list[str] = []

    # 3. Validate detection rules
    detection_schema_path = repo_root / "schemas" / "detection.schema.json"
    if detection_schema_path.exists():
        det_validator = load_schema(detection_schema_path)
        for rule_file in iter_yaml_files(repo_root / "detections" / "rules"):
            rel = rule_file.relative_to(repo_root).as_posix()
            known_content_paths.add(rel)
            data, load_err = load_yaml_file(rule_file)
            if load_err:
                errors.append(load_err)
                continue
            assert data is not None
            errors.extend(validate_against_schema(data, det_validator, rel))
            rule_id = data.get("id")
            if isinstance(rule_id, str):
                if rule_id in seen_content_ids:
                    errors.append(f"{rel}: duplicate detection or hunting id '{rule_id}'")
                seen_content_ids.add(rule_id)
            if "sentinel" in (data.get("targets") or []):
                sentinel_slugs.append(rule_file.stem)
            for adv_id in data.get("advisories") or []:
                if isinstance(adv_id, str):
                    content_adv_refs.setdefault(adv_id, set()).add(rel)
            errors.extend(
                validate_attack_references(
                    data.get("techniques", []),
                    data.get("tactics", []),
                    matrix,
                    rel,
                )
            )
            errors.extend(_validate_ism_controls(data.get("ism_controls"), known_isms, rel))
            errors.extend(
                validate_kql(
                    data.get("query", ""),
                    rel,
                    targets=data.get("targets"),
                )
            )
            errors.extend(_validate_tables_in_query(data.get("tables"), data.get("query", ""), rel))
            errors.extend(_validate_detection_semantics(data, rel))

    # 4. Validate hunting queries
    hunting_schema_path = repo_root / "schemas" / "hunting.schema.json"
    if hunting_schema_path.exists():
        hunt_validator = load_schema(hunting_schema_path)
        for hunt_file in iter_yaml_files(repo_root / "hunting"):
            rel = hunt_file.relative_to(repo_root).as_posix()
            known_content_paths.add(rel)
            data, load_err = load_yaml_file(hunt_file)
            if load_err:
                errors.append(load_err)
                continue
            assert data is not None
            errors.extend(validate_against_schema(data, hunt_validator, rel))
            hunt_id = data.get("id")
            if isinstance(hunt_id, str):
                if hunt_id in seen_content_ids:
                    errors.append(f"{rel}: duplicate detection or hunting id '{hunt_id}'")
                seen_content_ids.add(hunt_id)
            for adv_id in data.get("advisories") or []:
                if isinstance(adv_id, str):
                    content_adv_refs.setdefault(adv_id, set()).add(rel)
            errors.extend(
                validate_attack_references(
                    data.get("techniques", []),
                    data.get("tactics", []),
                    matrix,
                    rel,
                )
            )
            errors.extend(_validate_ism_controls(data.get("ism_controls"), known_isms, rel))
            errors.extend(validate_kql(data.get("query", ""), rel))
            errors.extend(_validate_tables_in_query(data.get("tables"), data.get("query", ""), rel))

    # 5. Validate advisories (if schema exists) and bidirectional links
    advisory_schema_path = repo_root / "schemas" / "advisory.schema.json"
    advisories_dir = repo_root / "advisories"
    advisory_links: dict[str, set[str]] = {}
    advisory_files_present = advisories_dir.exists() and bool(iter_yaml_files(advisories_dir))
    if advisory_schema_path.exists():
        adv_validator = load_schema(advisory_schema_path)
        seen_adv_ids: set[str] = set()
        for adv_file in iter_yaml_files(advisories_dir):
            rel = adv_file.relative_to(repo_root).as_posix()
            data, load_err = load_yaml_file(adv_file)
            if load_err:
                errors.append(load_err)
                continue
            assert data is not None
            errors.extend(validate_against_schema(data, adv_validator, rel))
            adv_id = data.get("id")
            if isinstance(adv_id, str):
                if adv_id in seen_adv_ids:
                    errors.append(f"{rel}: duplicate advisory id '{adv_id}'")
                seen_adv_ids.add(adv_id)
                linked = {
                    p for p in (data.get("linked_detections") or []) if isinstance(p, str)
                }
                advisory_links[adv_id] = linked
                status = data.get("status")
                if status == "mapped" and not linked:
                    errors.append(f"{rel}: status is 'mapped' but linked_detections is empty")
                if status == "not_applicable" and linked:
                    errors.append(
                        f"{rel}: status is 'not_applicable' but linked_detections is not empty"
                    )
                for linked_rel in sorted(linked):
                    if not (repo_root / linked_rel).is_file():
                        errors.append(
                            f"{rel}: linked_detections path '{linked_rel}' does not exist"
                        )
                    elif linked_rel in known_content_paths and linked_rel not in (
                        content_adv_refs.get(adv_id) or set()
                    ):
                        errors.append(
                            f"{rel}: linked_detections lists '{linked_rel}', which does not "
                            f"reference advisory '{adv_id}'"
                        )
            techniques = data.get("attack_techniques", [])
            if techniques:
                errors.extend(validate_attack_references(techniques, None, matrix, rel))
            errors.extend(_validate_ism_controls(data.get("ism_controls"), known_isms, rel))

    if advisory_files_present:
        for adv_id, refs in sorted(content_adv_refs.items()):
            if adv_id not in advisory_links:
                for ref in sorted(refs):
                    errors.append(f"{ref}: references unknown advisory id '{adv_id}'")
                continue
            for ref in sorted(refs - advisory_links[adv_id]):
                errors.append(
                    f"{ref}: references advisory '{adv_id}', which does not list '{ref}' in "
                    "linked_detections"
                )

    # 6. Validate Drover manifest coverage for Sentinel rules
    errors.extend(_validate_drover_coverage(repo_root, sentinel_slugs))

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate sentinel-detections-au repository.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.cwd(),
        help="Repository root directory (default: current working directory)",
    )
    args = parser.parse_args(argv)
    errors = validate_repository(args.root.resolve())
    if errors:
        print(f"Validation failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("All repository validation checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
