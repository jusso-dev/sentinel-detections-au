"""Unit tests for dual-target detection rule rendering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from pipeline import render
from pipeline.checks.schemas import load_schema, validate_against_schema
from pipeline.render import (
    render_all,
    render_defender_xdr,
    render_sentinel_arm,
    render_sentinel_yaml,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_rule() -> dict:
    return {
        "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "name": "Suspicious NTDS.dit Extraction via Ntdsutil",
        "description": (
            "Detects invocation of ntdsutil.exe with IFM parameters used to extract Active "
            "Directory credential databases."
        ),
        "version": "1.0.0",
        "severity": "High",
        "status": "production",
        "targets": ["sentinel", "defender_xdr"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
        "trigger_operator": "gt",
        "trigger_threshold": 0,
        "tactics": ["CredentialAccess"],
        "techniques": ["T1003.003"],
        "ism_controls": ["ISM-0580", "ISM-1405"],
        "advisories": ["acsc-2024-02-07-identifying-and-mitigating-living-off-the-land-techniques"],
        "tables": ["DeviceProcessEvents"],
        "required_data_connectors": [
            {"connector_id": "MicrosoftThreatProtection", "data_types": ["DeviceProcessEvents"]}
        ],
        "entity_mappings": [
            {
                "entity_type": "Host",
                "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}],
            }
        ],
        "query": (
            'DeviceProcessEvents | where FileName =~ "ntdsutil.exe" '
            '| where ProcessCommandLine has_all ("ac i ntds", "ifm") '
            "| project Timestamp, DeviceId, DeviceName, ProcessCommandLine, ReportId"
        ),
        "references": [
            "https://www.cyber.gov.au/advisory/identifying-and-mitigating-living-off-the-land-techniques"
        ],
    }


def test_render_sentinel_yaml_validates() -> None:
    validator = load_schema(REPO_ROOT / "schemas" / "sentinel-rule.schema.json")
    rendered = render_sentinel_yaml(_sample_rule())
    assert validate_against_schema(rendered, validator, "sentinel.yaml") == []
    assert rendered["kind"] == "Scheduled"
    assert rendered["relevantTechniques"] == ["T1003.003"]
    assert "ISM-0580" in rendered["description"]


def test_render_sentinel_arm_splits_subtechniques() -> None:
    arm = render_sentinel_arm(_sample_rule())
    assert arm["$schema"].startswith("https://schema.management.azure.com/")
    resource = arm["resources"][0]
    assert resource["type"] == "Microsoft.OperationalInsights/workspaces/providers/alertRules"
    props = resource["properties"]
    assert props["techniques"] == ["T1003"]
    assert props["subTechniques"] == ["T1003.003"]
    assert props["triggerOperator"] == "GreaterThan"
    assert props["enabled"] is True


def test_render_defender_xdr_validates() -> None:
    validator = load_schema(REPO_ROOT / "schemas" / "defender-xdr-rule.schema.json")
    rendered = render_defender_xdr(_sample_rule())
    assert validate_against_schema(rendered, validator, "xdr.json") == []
    assert rendered["@odata.type"] == "#microsoft.graph.security.detectionRule"
    assert rendered["id"] == _sample_rule()["id"]
    assert rendered["status"] == "enabled"
    assert rendered["schedule"]["frequency"] == "PT1H"
    assert rendered["detectionAction"]["alertTemplate"]["severity"] == "high"
    assert "automatedActions" not in rendered["detectionAction"]
    template = rendered["detectionAction"]["alertTemplate"]
    assert template["tactics"] == [
        {
            "tactic": "CredentialAccess",
            "techniques": [{"technique": "T1003", "subTechniques": ["T1003.003"]}],
        }
    ]
    assert template["entityMappings"] == {
        "hosts": [{"deviceIdColumn": "DeviceId", "nameColumn": "DeviceName"}]
    }


def test_defender_payload_omits_fields_removed_from_graph() -> None:
    removed = {"isEnabled", "period", "category", "mitreTechniques", "impactedAssets"}
    for path in (REPO_ROOT / "detections" / "defender-xdr").glob("*.json"):
        payload = json.loads(path.read_text(encoding="utf-8"))
        template = payload["detectionAction"]["alertTemplate"]
        assert not removed & (set(payload) | set(payload["schedule"]) | set(template)), path.name


def test_defender_rejects_unsupported_frequency() -> None:
    rule = _sample_rule() | {"query_frequency": "PT5M"}
    with pytest.raises(ValueError, match="cannot run a rule every PT5M"):
        render_defender_xdr(rule)


def test_sentinel_output_uses_attack_v18_and_time_generated() -> None:
    rule = _sample_rule() | {"tactics": ["DefenseEvasion"], "techniques": ["T1685.005", "T1685"]}
    rendered = render_sentinel_yaml(rule)
    assert rendered["relevantTechniques"] == ["T1070.001", "T1562.001"]
    assert "project TimeGenerated, DeviceId" in rendered["query"]
    assert "Timestamp" not in rendered["query"]
    props = render_sentinel_arm(rule)["resources"][0]["properties"]
    assert props["techniques"] == ["T1070", "T1562"]
    assert "Timestamp" not in props["query"]


def test_attack_v18_maps_t1666_and_enforces_sentinel_t1665_ceiling() -> None:
    for source, target in render.ATTACK_V20_TO_V18.items():
        assert int(target[1:5]) <= render.SENTINEL_MAX_ATTACK_TECHNIQUE, (source, target)

    rule_path = REPO_ROOT / "detections" / "rules" / "soc_azure_subscription_hijack.yaml"
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    assert "T1666" in rule["techniques"]
    sentinel_yaml = render_sentinel_yaml(rule)
    assert sentinel_yaml["relevantTechniques"] == ["T1484", "T1484.002", "T1485"]
    arm_props = render_sentinel_arm(rule)["resources"][0]["properties"]
    assert arm_props["techniques"] == ["T1484", "T1485"]
    assert arm_props["subTechniques"] == ["T1484.002"]

    unmapped_rule = _sample_rule() | {"tactics": ["Persistence"], "techniques": ["T1668"]}
    with pytest.raises(ValueError, match="exceeds Sentinel ceiling T1665"):
        render_sentinel_yaml(unmapped_rule)
    with pytest.raises(ValueError, match="exceeds Sentinel ceiling T1665"):
        render_sentinel_arm(unmapped_rule)


def test_all_rendered_artefacts_stay_within_sentinel_attack_ceiling() -> None:
    ceiling = render.SENTINEL_MAX_ATTACK_TECHNIQUE
    for path in sorted((REPO_ROOT / "detections" / "sentinel" / "yaml").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for tech in doc["relevantTechniques"]:
            assert int(tech[1:5]) <= ceiling, (path.name, tech)
    for path in sorted((REPO_ROOT / "detections" / "sentinel" / "arm").glob("*.json")):
        props = json.loads(path.read_text(encoding="utf-8"))["resources"][0]["properties"]
        for tech in props["techniques"] + props.get("subTechniques", []):
            assert int(tech[1:5]) <= ceiling, (path.name, tech)
    for path in sorted((REPO_ROOT / "detections" / "defender-xdr").glob("*.json")):
        tactics = json.loads(path.read_text(encoding="utf-8"))["detectionAction"][
            "alertTemplate"
        ]["tactics"]
        for entry in tactics:
            for item in entry["techniques"]:
                assert int(item["technique"][1:5]) <= ceiling, (path.name, item["technique"])
                for sub in item.get("subTechniques", []):
                    assert int(sub[1:5]) <= ceiling, (path.name, sub)


def test_to_sentinel_query_preserves_strings_comments_and_dot_properties() -> None:
    query = (
        "// Preserve Timestamp in comments\n"
        "AuditLogs\n"
        "| where Timestamp > ago(1h)\n"
        "| where Timestamp between (ago(2h) .. Timestamp)\n"
        '| where OperationName == "Update StsRefreshTokenValidFrom Timestamp"\n'
        "| where OperationName != 'Update Timestamp'\n"
        '| where Details matches regex @"Timestamp\\d+"\n'
        "| where Raw !contains ```Timestamp```\n"
        "| extend InnerTs = AdditionalFields.Timestamp\n"
        "| project Timestamp, InnerTs"
    )
    rendered = render._to_sentinel_query(query)
    assert "// Preserve Timestamp in comments" in rendered
    assert "| where TimeGenerated > ago(1h)" in rendered
    assert "| where TimeGenerated between (ago(2h) .. TimeGenerated)" in rendered
    assert '"Update StsRefreshTokenValidFrom Timestamp"' in rendered
    assert "'Update Timestamp'" in rendered
    assert '@"Timestamp\\d+"' in rendered
    assert "```Timestamp```" in rendered
    assert "AdditionalFields.Timestamp" in rendered
    assert "| project TimeGenerated, InnerTs" in rendered


def test_admin_changed_user_auth_keeps_sts_refresh_operation_name() -> None:
    rule_path = REPO_ROOT / "detections" / "rules" / "soc_identity_admin_changed_user_auth.yaml"
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    expected = '"Update StsRefreshTokenValidFrom Timestamp"'
    assert expected in render_sentinel_yaml(rule)["query"]
    assert expected in render_sentinel_arm(rule)["resources"][0]["properties"]["query"]


def test_render_all_and_drift_check(tmp_path: Path) -> None:
    # Copy schemas into temp root
    schemas_dst = tmp_path / "schemas"
    schemas_dst.mkdir(parents=True)
    for schema_name in ("sentinel-rule.schema.json", "defender-xdr-rule.schema.json"):
        (schemas_dst / schema_name).write_text(
            (REPO_ROOT / "schemas" / schema_name).read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    rules_dir = tmp_path / "detections" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "sample_ntdsutil.yaml").write_text(
        yaml.safe_dump(_sample_rule(), sort_keys=False),
        encoding="utf-8",
    )

    assert render_all(tmp_path, check_only=False) == []
    assert render_all(tmp_path, check_only=True) == []

    # Introduce drift and verify --check catches it
    xdr_file = tmp_path / "detections" / "defender-xdr" / "sample_ntdsutil.json"
    data = json.loads(xdr_file.read_text(encoding="utf-8"))
    data["displayName"] = "Tampered Name"
    xdr_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    drift_errors = render_all(tmp_path, check_only=True)
    assert any("out of date" in err for err in drift_errors)


def test_repo_rendered_outputs_in_sync() -> None:
    assert render_all(REPO_ROOT, check_only=True) == []


def test_sentinel_only_entity_types_render_and_mailbox_maps_to_graph() -> None:
    # https://learn.microsoft.com/en-us/azure/sentinel/entities-reference
    rule = _sample_rule()
    rule["targets"] = ["sentinel", "defender_xdr"]
    rule["query"] = (
        "CloudAppEvents | project Timestamp, ReportId, AccountObjectId, MailboxOwner, "
        "ResourceId, GroupSid"
    )
    rule["entity_mappings"] = [
        {
            "entity_type": "AzureResource",
            "field_mappings": [{"identifier": "ResourceId", "column_name": "ResourceId"}],
        },
        {
            "entity_type": "Mailbox",
            "field_mappings": [
                {"identifier": "MailboxPrimaryAddress", "column_name": "MailboxOwner"}
            ],
        },
        {
            "entity_type": "SecurityGroup",
            "field_mappings": [{"identifier": "SID", "column_name": "GroupSid"}],
        },
    ]
    canonical = load_schema(REPO_ROOT / "schemas" / "detection.schema.json")
    assert validate_against_schema(rule, canonical, "rule") == []
    sentinel = render_sentinel_yaml(rule)
    assert [m["entityType"] for m in sentinel["entityMappings"]] == [
        "AzureResource",
        "Mailbox",
        "SecurityGroup",
    ]
    xdr = render_defender_xdr(rule)
    xdr_validator = load_schema(REPO_ROOT / "schemas" / "defender-xdr-rule.schema.json")
    assert validate_against_schema(xdr, xdr_validator, "xdr.json") == []
    entities = xdr["detectionAction"]["alertTemplate"]["entityMappings"]
    assert entities["mailboxes"] == [{"primaryAddressColumn": "MailboxOwner"}]
    assert set(entities) == {"accounts", "mailboxes"}


def test_new_entity_types_reject_unknown_identifiers() -> None:
    rule = _sample_rule()
    rule["entity_mappings"] = [
        {
            "entity_type": "AzureResource",
            "field_mappings": [{"identifier": "Name", "column_name": "ResourceId"}],
        }
    ]
    canonical = load_schema(REPO_ROOT / "schemas" / "detection.schema.json")
    assert validate_against_schema(rule, canonical, "rule") != []


def test_output_columns_ignore_operators_after_project() -> None:
    query = (
        "CloudAppEvents\n| project Timestamp, ReportId, AccountObjectId, MailboxOwner\n"
        "| where isnotempty(MailboxOwner)"
    )
    columns = ["Timestamp", "ReportId", "AccountObjectId", "MailboxOwner"]
    assert render._output_columns(query) == columns
    mailbox = {"identifier": "MailboxPrimaryAddress", "column_name": "MailboxOwner"}
    mappings = [{"entity_type": "Mailbox", "field_mappings": [mailbox]}]
    entities = render._xdr_entity_mappings(query, mappings)
    assert entities["mailboxes"] == [{"primaryAddressColumn": "MailboxOwner"}]


def test_output_columns_handles_strings_functions_unions_and_summarize() -> None:
    # Pipes and commas inside string literals and function calls must not split or truncate columns.
    mcp_query = (
        "DeviceProcessEvents\n"
        "| summarize SampleCmds = make_set(ProcessCommandLine, 5), arg_max(Timestamp, ReportId) "
        "by DeviceId, DeviceName\n"
        "| project Timestamp, DeviceId, DeviceName, "
        'SampleCommands = strcat_array(SampleCmds, " | "), '
        'Details = strcat(DeviceName, " -> ", RemoteIP), ReportId'
    )
    assert render._output_columns(mcp_query) == [
        "Timestamp",
        "DeviceId",
        "DeviceName",
        "SampleCommands",
        "Details",
        "ReportId",
    ]

    # Parenthesised union branches followed by extend must drop closing parens and include extend.
    union_query = (
        "union\n"
        "  (DeviceFileEvents | project Timestamp, DeviceId, SHA256, ReportId),\n"
        "  (DeviceProcessEvents | project Timestamp, DeviceId, SHA256, ReportId)\n"
        '| extend HashAlgorithm = iff(isnotempty(SHA256), "SHA256", "")'
    )
    assert render._output_columns(union_query) == [
        "Timestamp",
        "DeviceId",
        "SHA256",
        "ReportId",
        "HashAlgorithm",
    ]

    # Summarize-only final statements must not leak columns dropped from earlier let projections.
    summarize_query = (
        "let Files = materialize(DeviceFileEvents\n"
        "  | project Timestamp, ReportId, DeviceId, FileName, "
        'Technique = strcat("x: ", FileName));\n'
        "let Extra = DeviceInfo | summarize Owner = take_any(DeviceName) by DeviceId;\n"
        "Files\n"
        "| summarize arg_max(Timestamp, ReportId), Techniques = make_set(Technique, 5) "
        "by DeviceId, bin(Timestamp, 1h)\n"
        "| lookup kind=leftouter Extra on DeviceId\n"
        "| extend Summary = strcat_array(Techniques, '; ')\n"
        "| project-away Techniques"
    )
    assert render._output_columns(summarize_query) == [
        "DeviceId",
        "Timestamp",
        "ReportId",
        "Owner",
        "Summary",
    ]


def test_xdr_entity_mappings_fallback_for_declared_sentinel_entities() -> None:
    query = (
        "DeviceFileEvents\n"
        "| project Timestamp, ReportId, DeviceId, DeviceName, SenderIPv4, SuccessAccount, "
        "InitiatingProcessFileName, InitiatingProcessSHA256"
    )
    sentinel_mappings = [
        {
            "entity_type": "IP",
            "field_mappings": [{"identifier": "Address", "column_name": "SenderIPv4"}],
        },
        {
            "entity_type": "Account",
            "field_mappings": [{"identifier": "Name", "column_name": "SuccessAccount"}],
        },
        {
            "entity_type": "File",
            "field_mappings": [
                {"identifier": "Name", "column_name": "InitiatingProcessFileName"}
            ],
        },
        {
            "entity_type": "FileHash",
            "field_mappings": [
                {"identifier": "Value", "column_name": "InitiatingProcessSHA256"}
            ],
        },
    ]
    entities = render._xdr_entity_mappings(query, sentinel_mappings)
    assert entities["ips"] == [{"addressColumn": "SenderIPv4"}]
    assert entities["accounts"] == [{"nameColumn": "SuccessAccount"}]
    assert entities["files"] == [
        {
            "nameColumn": "InitiatingProcessFileName",
            "sha256Column": "InitiatingProcessSHA256",
        }
    ]


def test_output_columns_matches_runtime_columns_for_all_rules() -> None:
    from pipeline.kql_harness import _case_tables, evaluate_kql

    rules_dir = REPO_ROOT / "detections" / "rules"
    samples_dir = REPO_ROOT / "tests" / "sample_data"
    for rule_file in sorted(rules_dir.glob("*.yaml")):
        rule = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
        sample = yaml.safe_load((samples_dir / rule_file.name).read_text(encoding="utf-8"))
        case = sample["positive_cases"][0]
        hits = evaluate_kql(
            rule["query"],
            _case_tables(case, sample.get("table")),
            sample.get("now"),
        )
        assert hits, rule_file.name
        assert set(render._output_columns(rule["query"])) == set(hits[0].keys()), rule_file.name
