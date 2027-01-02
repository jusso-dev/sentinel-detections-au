"""Unit tests for repository validation checks."""

from __future__ import annotations

import shutil
from pathlib import Path

import yaml

from pipeline.checks.attack import load_attack_matrix, validate_attack_references
from pipeline.checks.kql import validate_kql
from pipeline.checks.schemas import load_schema, validate_against_schema
from pipeline.checks.style import check_text_style
from pipeline.validate import validate_repository

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_style_check_clean_text() -> None:
    res = check_text_style("Plain Australian English: organisation, licence.", "docs/sample.md")
    assert res == []


def test_style_check_rejects_em_dash() -> None:
    errors = check_text_style("This has an em dash \u2014 not allowed.", "docs/sample.md")
    assert any("em dash" in err for err in errors)


def test_style_check_rejects_emoji() -> None:
    errors = check_text_style("Alert fired \U0001f6a8", "docs/sample.md")
    assert any("emoji" in err for err in errors)


def test_kql_valid_query() -> None:
    query = """
    // Detect encoded PowerShell execution
    let lookback = 1h;
    DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where FileName =~ "powershell.exe"
    | where ProcessCommandLine has_any ("-enc", "-EncodedCommand")
    | project Timestamp, DeviceId, DeviceName, AccountName, ProcessCommandLine, ReportId
    """
    assert validate_kql(query, "sample.yaml", targets=["sentinel", "defender_xdr"]) == []


def test_kql_rejects_unbalanced_parentheses() -> None:
    query = 'DeviceProcessEvents | where (FileName == "cmd.exe"'
    errors = validate_kql(query, "bad.yaml")
    assert any("unclosed delimiter" in err for err in errors)


def test_kql_rejects_unknown_operator() -> None:
    query = 'DeviceProcessEvents | bogusop FileName == "cmd.exe"'
    errors = validate_kql(query, "bad.yaml")
    assert any("unrecognised KQL pipe operator" in err for err in errors)


def test_kql_rejects_trailing_pipe() -> None:
    query = 'DeviceProcessEvents | where FileName == "cmd.exe" |'
    errors = validate_kql(query, "bad.yaml")
    assert any("empty pipe segment" in err for err in errors)


def test_kql_requires_timestamp_for_defender_xdr() -> None:
    query = 'SecurityEvent | where EventID == 4688 | project TimeGenerated, Computer'
    errors = validate_kql(query, "xdr.yaml", targets=["defender_xdr"])
    assert any("Timestamp" in err for err in errors)


def test_kql_xdr_checks_ignore_comments_and_strings() -> None:
    query = (
        "// Timestamp DeviceId\n"
        'SecurityEvent | where EventData has "Timestamp" and EventData has "DeviceId" '
        "| project TimeGenerated, Computer"
    )
    errors = validate_kql(query, "xdr.yaml", targets=["defender_xdr"])
    assert any("Timestamp" in err for err in errors)
    assert any("entity or report identifier" in err for err in errors)


def test_attack_matrix_validation() -> None:
    matrix = load_attack_matrix(REPO_ROOT / "mappings" / "mitre-attack-enterprise.json")
    assert validate_attack_references(["T1059.001"], ["Execution"], matrix, "rule.yaml") == []

    bad_id = validate_attack_references(["T9999"], ["Execution"], matrix, "rule.yaml")
    assert any("not found" in err for err in bad_id)

    bad_tactic = validate_attack_references(["T1059.001"], ["Exfiltration"], matrix, "rule.yaml")
    assert any("none of which match" in err for err in bad_tactic)


def test_detection_schema_validation() -> None:
    validator = load_schema(REPO_ROOT / "schemas" / "detection.schema.json")
    valid_rule = {
        "id": "11111111-2222-3333-4444-555555555555",
        "name": "Encoded PowerShell Command Execution",
        "description": "Detects execution of PowerShell with encoded command arguments.",
        "severity": "Medium",
        "status": "production",
        "targets": ["sentinel", "defender_xdr"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
        "tactics": ["Execution"],
        "techniques": ["T1059.001"],
        "ism_controls": ["ISM-1623"],
        "tables": ["DeviceProcessEvents"],
        "query": (
            'DeviceProcessEvents | where FileName =~ "powershell.exe" '
            "| project Timestamp, DeviceId"
        ),
        "references": ["https://www.cyber.gov.au/alerts-and-advisories"],
    }
    assert validate_against_schema(valid_rule, validator, "valid.yaml") == []

    invalid_rule = dict(valid_rule)
    invalid_rule["severity"] = "Critical"
    assert validate_against_schema(invalid_rule, validator, "invalid.yaml")


def test_repository_validates_cleanly() -> None:
    assert validate_repository(REPO_ROOT) == []


def test_kql_xdr_rejects_timegenerated_and_unprojected_timestamp() -> None:
    with_tg = (
        'DeviceProcessEvents | where TimeGenerated > ago(1h) '
        "| project Timestamp = TimeGenerated, DeviceId, ReportId"
    )
    tg_errors = validate_kql(with_tg, "xdr.yaml", targets=["defender_xdr"])
    assert any("TimeGenerated" in err for err in tg_errors)

    dropped_ts = (
        "DeviceProcessEvents | where Timestamp > ago(1h) and isnotempty(DeviceId) "
        "| project FileName, ProcessCommandLine"
    )
    proj_errors = validate_kql(dropped_ts, "xdr.yaml", targets=["defender_xdr"])
    assert any("must project 'Timestamp'" in err for err in proj_errors)
    assert any("should project an entity or report identifier" in err for err in proj_errors)


def test_kql_regex_validation_enforces_re2_and_syntax() -> None:
    valid = (
        'DeviceProcessEvents | where ProcessCommandLine matches regex @"(?i)^foo\\d+\\z" '
        '| extend Host = extract(@"([a-z0-9-]+)\\.example\\.com", 1, ProcessCommandLine) '
        '| extend Clean = replace_regex(ProcessCommandLine, @"\\s+", " ") '
        "| project Timestamp, DeviceId, Host, Clean"
    )
    assert validate_kql(valid, "ok.yaml", targets=["defender_xdr"]) == []

    lookahead = (
        'DeviceProcessEvents | where ProcessCommandLine matches regex @"(?=foo)bar" '
        "| project Timestamp, DeviceId"
    )
    assert any("lookaround" in err for err in validate_kql(lookahead, "la.yaml"))

    lookbehind = (
        'DeviceProcessEvents | extend M = extract(@"(?<=http://)[^/]+", 0, ProcessCommandLine) '
        "| project Timestamp, DeviceId, M"
    )
    assert any("lookaround" in err for err in validate_kql(lookbehind, "lb.yaml"))

    backref = (
        'DeviceProcessEvents | extend S = replace_regex(ProcessCommandLine, @"([a-z]+)\\1", "") '
        "| project Timestamp, DeviceId, S"
    )
    assert any("backreference" in err for err in validate_kql(backref, "br.yaml"))

    broken = (
        'DeviceProcessEvents | where ProcessCommandLine matches regex @"[unclosed" '
        "| project Timestamp, DeviceId"
    )
    assert any("invalid KQL regex" in err for err in validate_kql(broken, "badre.yaml"))


def test_detection_schema_enforces_entity_limits_and_identifiers() -> None:
    validator = load_schema(REPO_ROOT / "schemas" / "detection.schema.json")
    base = {
        "id": "11111111-2222-3333-4444-555555555555",
        "name": "Sample Entity Mapping Rule",
        "description": "Validates entity mapping schema limits and identifier names.",
        "severity": "Medium",
        "status": "production",
        "targets": ["sentinel"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
        "tactics": ["Execution"],
        "techniques": ["T1059.001"],
        "ism_controls": ["ISM-0580"],
        "tables": ["DeviceProcessEvents"],
        "query": "DeviceProcessEvents | project TimeGenerated, RemoteIP",
        "references": ["https://learn.microsoft.com/en-us/azure/sentinel/entities-reference"],
    }

    bad_ip = dict(
        base,
        entity_mappings=[
            {
                "entity_type": "IP",
                "field_mappings": [{"identifier": "IpAddress", "column_name": "RemoteIP"}],
            }
        ],
    )
    assert validate_against_schema(bad_ip, validator, "bad_ip.yaml")

    too_many_entities = dict(
        base,
        entity_mappings=[
            {
                "entity_type": "IP",
                "field_mappings": [{"identifier": "Address", "column_name": "RemoteIP"}],
            }
            for _ in range(11)
        ],
    )
    assert validate_against_schema(too_many_entities, validator, "too_many.yaml")

    too_many_fields = dict(
        base,
        entity_mappings=[
            {
                "entity_type": "Account",
                "field_mappings": [
                    {"identifier": "Name", "column_name": "A"},
                    {"identifier": "NTDomain", "column_name": "B"},
                    {"identifier": "Sid", "column_name": "C"},
                    {"identifier": "AadUserId", "column_name": "D"},
                ],
            }
        ],
    )
    assert validate_against_schema(too_many_fields, validator, "too_many_fields.yaml")


def _seed_mini_repo(tmp_path: Path) -> Path:
    for folder in ("schemas", "mappings"):
        dst = tmp_path / folder
        dst.mkdir(parents=True)
        for path in (REPO_ROOT / folder).glob("*"):
            if path.is_file():
                shutil.copy2(path, dst / path.name)

    rule = {
        "id": "11111111-2222-4333-8444-555555555555",
        "name": "Sample Cross-Reference Rule",
        "description": "Detects encoded PowerShell commands for cross-reference validation tests.",
        "severity": "Medium",
        "status": "experimental",
        "targets": ["sentinel", "defender_xdr"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
        "tactics": ["Execution"],
        "techniques": ["T1059.001"],
        "ism_controls": ["ISM-0580"],
        "advisories": ["acsc-2026-01-01-sample"],
        "tables": ["DeviceProcessEvents"],
        "entity_mappings": [
            {
                "entity_type": "Host",
                "field_mappings": [{"identifier": "FullName", "column_name": "DeviceName"}],
            }
        ],
        "custom_details": {"Command": "ProcessCommandLine"},
        "defender_xdr": {
            "impacted_assets": [{"type": "device", "identifier": "deviceId", "column": "DeviceId"}]
        },
        "query": (
            'DeviceProcessEvents | where FileName =~ "powershell.exe" '
            "| project Timestamp, DeviceId, DeviceName, ProcessCommandLine, ReportId"
        ),
        "references": ["https://www.cyber.gov.au/alerts-and-advisories"],
    }
    advisory = {
        "id": "acsc-2026-01-01-sample",
        "title": "Sample ASD ACSC Advisory",
        "date": "2026-01-01",
        "source": "advisories",
        "link": "https://www.cyber.gov.au/advisory/sample",
        "status": "mapped",
        "needs_human_review": False,
        "summary": "Independent summary of a sample advisory for validation unit testing.",
        "attack_techniques": ["T1059.001"],
        "affected_products": ["Microsoft Windows"],
        "iocs": {"published": False},
        "ism_controls": ["ISM-0580"],
        "linked_detections": ["detections/rules/sample_rule.yaml"],
        "attribution": "Summarised independently from official ASD ACSC advisory.",
        "extraction_metadata": {
            "extracted_at": "2026-01-01",
            "method": "manual",
            "llm_assisted": False,
        },
    }
    (tmp_path / "detections" / "rules").mkdir(parents=True)
    (tmp_path / "advisories").mkdir(parents=True)
    (tmp_path / "detections" / "rules" / "sample_rule.yaml").write_text(
        yaml.safe_dump(rule, sort_keys=False), encoding="utf-8"
    )
    (tmp_path / "advisories" / "acsc-2026-01-01-sample.yaml").write_text(
        yaml.safe_dump(advisory, sort_keys=False), encoding="utf-8"
    )
    (tmp_path / "drover.yaml").write_text(
        yaml.safe_dump(
            {
                "apiVersion": "drover/v1",
                "name": "test",
                "analyticRules": ["./detections/sentinel/yaml/sample_*.yaml"],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return tmp_path


def test_validate_repository_catches_cross_reference_and_semantic_errors(tmp_path: Path) -> None:
    root = _seed_mini_repo(tmp_path)
    assert validate_repository(root) == []

    # Break schedule, tables, entity mappings, custom details, ISM, advisory link and Drover glob.
    rule_path = root / "detections" / "rules" / "sample_rule.yaml"
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    rule["query_frequency"] = "P1D"
    rule["query_period"] = "PT1H"
    rule["tables"] = ["DeviceProcessEvents", "DeviceNetworkEvents"]
    rule["ism_controls"] = ["ISM-9999"]
    rule["advisories"] = ["acsc-2026-01-01-missing"]
    rule["entity_mappings"] = [
        {
            "entity_type": "Host",
            "field_mappings": [
                {"identifier": "FullName", "column_name": "MissingHostCol"},
                {"identifier": "FullName", "column_name": "DeviceName"},
            ],
        }
    ]
    rule["custom_details"] = {"MissingDetail": "NoSuchCol"}
    rule["defender_xdr"]["impacted_assets"][0]["column"] = "MissingDeviceId"
    rule_path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")

    # Add a hunting query colliding with the detection ID.
    (root / "hunting").mkdir(parents=True)
    hunt = {
        "id": rule["id"],
        "name": "Duplicate ID Hunting Query",
        "description": "Hunting query deliberately sharing a detection rule ID.",
        "tactics": ["Execution"],
        "techniques": ["T1059.001"],
        "ism_controls": ["ISM-0580"],
        "tables": ["DeviceProcessEvents"],
        "query": "DeviceProcessEvents | project Timestamp, DeviceId",
        "references": ["https://www.cyber.gov.au/alerts-and-advisories"],
    }
    (root / "hunting" / "dup_hunt.yaml").write_text(
        yaml.safe_dump(hunt, sort_keys=False), encoding="utf-8"
    )

    # Remove matching glob from drover.yaml.
    (root / "drover.yaml").write_text(
        yaml.safe_dump(
            {
                "apiVersion": "drover/v1",
                "name": "test",
                "analyticRules": ["./detections/sentinel/yaml/other_*.yaml"],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    errors = validate_repository(root)
    assert any(
        "query_period (PT1H) must be greater than or equal to query_frequency" in e
        for e in errors
    )
    assert any("declared table 'DeviceNetworkEvents'" in e for e in errors)
    assert any("ISM-9999" in e for e in errors)
    assert any("unknown advisory id 'acsc-2026-01-01-missing'" in e for e in errors)
    assert any("does not reference advisory 'acsc-2026-01-01-sample'" in e for e in errors)
    assert any("duplicate identifier 'FullName'" in e for e in errors)
    assert any("entity mapping column 'MissingHostCol'" in e for e in errors)
    assert any("custom detail 'MissingDetail' column 'NoSuchCol'" in e for e in errors)
    assert any("impacted_assets column 'MissingDeviceId'" in e for e in errors)
    assert any("duplicate detection or hunting id" in e for e in errors)
    assert any("drover.yaml: rendered Sentinel rule" in e for e in errors)


def test_validate_repository_catches_advisory_status_and_one_way_links(tmp_path: Path) -> None:
    root = _seed_mini_repo(tmp_path)
    adv_path = root / "advisories" / "acsc-2026-01-01-sample.yaml"
    adv = yaml.safe_load(adv_path.read_text(encoding="utf-8"))
    adv["linked_detections"] = []
    adv_path.write_text(yaml.safe_dump(adv, sort_keys=False), encoding="utf-8")

    errors = validate_repository(root)
    assert any("status is 'mapped' but linked_detections is empty" in e for e in errors)
    assert any("does not list 'detections/rules/sample_rule.yaml'" in e for e in errors)

    adv["status"] = "not_applicable"
    adv["linked_detections"] = ["detections/rules/nonexistent.yaml"]
    adv_path.write_text(yaml.safe_dump(adv, sort_keys=False), encoding="utf-8")

    errors2 = validate_repository(root)
    assert any(
        "status is 'not_applicable' but linked_detections is not empty" in e for e in errors2
    )
    assert any(
        "linked_detections path 'detections/rules/nonexistent.yaml' does not exist" in e
        for e in errors2
    )


def test_validate_repository_catches_unmapped_attack_ceiling_and_xdr_frequency(
    tmp_path: Path,
) -> None:
    root = _seed_mini_repo(tmp_path)
    rule_path = root / "detections" / "rules" / "sample_rule.yaml"
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    rule["tactics"] = ["Persistence"]
    rule["techniques"] = ["T1668"]
    rule["query_frequency"] = "PT5M"
    rule["query_period"] = "PT1H"
    rule_path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")

    errors = validate_repository(root)
    assert any(
        "ATT&CK technique 'T1668' exceeds Sentinel/XDR ceiling T1665" in e for e in errors
    )
    assert any("Defender XDR schedule frequency (PT5M)" in e for e in errors)
