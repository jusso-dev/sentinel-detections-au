"""Tests for the SOC baseline packs and the bulk import manifest."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest
import yaml

from pipeline.kql_harness import _expand_rows, evaluate_kql

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES = {
    path.stem: yaml.safe_load(path.read_text(encoding="utf-8"))
    for path in sorted((REPO_ROOT / "detections" / "rules").glob("*.yaml"))
}
PACKS = ("identity", "endpoint", "email", "m365", "azure", "network", "health", "ad", "devops")


@pytest.mark.parametrize("pack", PACKS)
def test_every_pack_has_rules(pack: str) -> None:
    assert [slug for slug in RULES if slug.startswith(f"soc_{pack}_")]


def test_every_baseline_rule_belongs_to_a_documented_pack() -> None:
    guide = (REPO_ROOT / "docs" / "soc-baseline.md").read_text(encoding="utf-8")
    for pack in PACKS:
        assert f"`soc_{pack}_*`" in guide
    prefixes = tuple(f"soc_{pack}_" for pack in PACKS)
    assert [s for s in RULES if s.startswith("soc_") and not s.startswith(prefixes)] == []


def test_rule_ids_and_names_are_unique() -> None:
    # Both importers match existing rules by id, and Defender XDR also by name.
    for field in ("id", "name"):
        counts = Counter(rule[field].lower() for rule in RULES.values())
        assert [value for value, count in counts.items() if count > 1] == []


def test_drover_manifest_imports_every_rule_once_and_disabled() -> None:
    manifest = yaml.safe_load((REPO_ROOT / "drover.yaml").read_text(encoding="utf-8"))
    matched = Counter(path for glob in manifest["analyticRules"] for path in REPO_ROOT.glob(glob))
    rendered = set((REPO_ROOT / "detections" / "sentinel" / "yaml").glob("*.yaml"))
    assert set(matched) == rendered
    assert set(matched.values()) == {1}
    for path in rendered:
        assert yaml.safe_load(path.read_text(encoding="utf-8"))["enabled"] is False, path.name


def test_expand_rows_repeats_and_numbers_sample_rows() -> None:
    rows = _expand_rows([{"_repeat": 2, "User": "user{i}", "Port": 22}, {"User": "x"}])
    assert rows == [
        {"User": "user1", "Port": 22},
        {"User": "user2", "Port": 22},
        {"User": "x"},
    ]


def test_evaluate_kql_time_aggregates_and_arg_max() -> None:
    query = """
    SigninLogs
    | summarize Fails = countif(ResultType == "1"), LastOk = maxif(T, ResultType == "0"),
        FirstFail = minif(T, ResultType == "1"), arg_max(T, IP) by User
    | where LastOk > FirstFail
    | project User, Fails, IP
    """
    rows = [
        {"User": "a", "ResultType": "1", "T": "2026-12-01T01:00:00Z", "IP": "192.0.2.1"},
        {"User": "a", "ResultType": "0", "T": "2026-12-01T02:00:00Z", "IP": "192.0.2.2"},
        {"User": "b", "ResultType": "0", "T": "2026-12-01T01:00:00Z", "IP": "192.0.2.3"},
        {"User": "b", "ResultType": "1", "T": "2026-12-01T02:00:00Z", "IP": "192.0.2.4"},
    ]
    assert evaluate_kql(query, {"SigninLogs": rows}) == [
        {"User": "a", "Fails": 1, "IP": "192.0.2.2"}
    ]


def test_evaluate_kql_dynamic_list_regex_and_private_address() -> None:
    query = r"""
    let Expected = dynamic(["AU", "NZ"]);
    T
    | where Location !in (Expected) and Name matches regex "(?i)\\.iso$"
    | where not(ipv4_is_private(IP))
    | extend Port = extract("port ([0-9]+)", 1, Message)
    | project Name, Port
    """
    row = {"Location": "RO", "Name": "a.ISO", "IP": "198.51.100.1", "Message": "port 22 open"}
    rows = [row, row | {"Location": "AU"}, row | {"Name": "a.doc"}, row | {"IP": "10.0.0.1"}]
    assert evaluate_kql(query, {"T": rows}) == [{"Name": "a.ISO", "Port": "22"}]


@pytest.mark.parametrize(
    ("slug", "operation", "target_resources"),
    [
        (
            "identity_ai_high_risk_oauth_consent",
            "Add app role assignment to service principal",
            [
                {
                    "displayName": "Rogue-AI-App",
                    "modifiedProperties": [
                        {"displayName": "AppRole.Value", "newValue": "Application.ReadWrite.All"}
                    ],
                }
            ],
        ),
        (
            "identity_ai_service_app_credential_add",
            "Update application",
            [
                {
                    "displayName": "Enterprise-AI-App",
                    "modifiedProperties": [{"displayName": "FederatedIdentityCredentials"}],
                }
            ],
        ),
        (
            "soc_identity_domain_federation_changed",
            "Set federation settings on domain",
            [{"displayName": "example.com.au", "modifiedProperties": []}],
        ),
        (
            "soc_identity_elevated_access_azure",
            "User has elevated their access to User Access Administrator for their Azure Resources",
            [{"displayName": "Tenant", "modifiedProperties": []}],
        ),
        (
            "soc_identity_high_privilege_app_role",
            "Add app role assignment to service principal",
            [
                {
                    "displayName": "Microsoft Graph",
                    "modifiedProperties": [
                        {
                            "displayName": "AppRole.Value",
                            "newValue": '"DelegatedPermissionGrant.ReadWrite.All"',
                        }
                    ],
                }
            ],
        ),
        (
            "soc_identity_mfa_disabled_for_user",
            "Admin deleted security info",
            [
                {
                    "displayName": "jcitizen@example.com.au",
                    "userPrincipalName": "jcitizen@example.com.au",
                    "modifiedProperties": [],
                }
            ],
        ),
        (
            "soc_identity_pim_alert_disabled",
            "Disable PIM alert",
            [{"displayName": "Roles are being assigned outside of PIM", "modifiedProperties": []}],
        ),
        (
            "soc_identity_pim_permanent_assignment",
            "Add member to role in PIM completed (permanent)",
            [{"displayName": "Global Administrator", "modifiedProperties": []}],
        ),
        (
            "soc_identity_privileged_role_outside_pim",
            "Add scoped member to role",
            [
                {
                    "displayName": "newadmin@example.com.au",
                    "userPrincipalName": "newadmin@example.com.au",
                    "modifiedProperties": [
                        {"displayName": "Role.DisplayName", "newValue": '"User Administrator"'}
                    ],
                }
            ],
        ),
    ],
)
def test_entra_audit_production_rules_enrich_app_initiated_ip(
    slug: str,
    operation: str,
    target_resources: list[dict],
) -> None:
    tables = {
        "AuditLogs": [
            {
                "TimeGenerated": "2026-12-01T03:00:00Z",
                "OperationName": operation,
                "Result": "success",
                "Identity": "Automation-SPN",
                "InitiatedBy": {
                    "app": {"displayName": "Automation-SPN", "ipAddress": "203.0.113.20"}
                },
                "TargetResources": target_resources,
            }
        ],
        "ThreatIntelIndicators": [
            {
                "TimeGenerated": "2026-11-30T03:30:00Z",
                "Id": "indicator--1",
                "ObservableKey": "ipv4-addr:value",
                "ObservableValue": "203.0.113.20",
                "IsActive": True,
                "Revoked": False,
                "IsDeleted": False,
                "ValidUntil": "2027-06-30T00:00:00Z",
            }
        ],
    }
    hits = evaluate_kql(RULES[slug]["query"], tables, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["IPAddress"] == "203.0.113.20"
    assert hits[0]["ThreatIntelMatch"] == "indicator--1"


def test_ca_policy_changed_enriches_app_initiated_ip() -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_identity_ca_policy_changed.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(
        c for c in sample["positive_cases"] if "service principal" in c["name"].lower()
    )
    hits = evaluate_kql(
        RULES["soc_identity_ca_policy_changed"]["query"],
        case["tables"],
        now=sample["now"],
    )
    assert len(hits) == 1
    assert hits[0]["IPAddress"] == "203.0.113.20"
    assert hits[0]["ThreatIntelMatch"] == "indicator--1"


def test_sentinel_content_deleted_classifies_disabled_automation_rule() -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_azure_sentinel_content_deleted.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(c for c in sample["positive_cases"] if c["name"] == "Automation rule disabled")
    hits = evaluate_kql(
        RULES["soc_azure_sentinel_content_deleted"]["query"],
        {"AzureActivity": case["rows"]},
        now=sample["now"],
    )
    assert len(hits) == 1
    assert hits[0]["Change"] == "Automation rule disabled"


def test_privileged_role_assignment_reads_response_body_and_preserves_start_ip() -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_azure_privileged_role_assignment.yaml").read_text(
            encoding="utf-8"
        )
    )
    resp_case = next(
        c for c in sample["positive_cases"] if "responseBody" in c["name"]
    )
    resp_hits = evaluate_kql(
        RULES["soc_azure_privileged_role_assignment"]["query"],
        {"AzureActivity": resp_case["rows"]},
        now=sample["now"],
    )
    assert len(resp_hits) == 1
    assert resp_hits[0]["PrincipalType"] == "ServicePrincipal"
    assert resp_hits[0]["CallerIpAddress"] == "203.0.113.20"

    ti_case = next(
        c for c in sample["positive_cases"] if "only in Start record" in c["name"]
    )
    ti_hits = evaluate_kql(
        RULES["soc_azure_privileged_role_assignment"]["query"],
        ti_case["tables"],
        now=sample["now"],
    )
    assert len(ti_hits) == 1
    assert ti_hits[0]["CallerIpAddress"] == "203.0.113.20"
    assert ti_hits[0]["ThreatIntelMatch"] == "indicator--1"


def test_aks_cluster_admin_binding_reads_response_object_on_patch() -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_azure_aks_cluster_admin_binding.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(
        c for c in sample["positive_cases"] if "ResponseObject" in c["name"]
    )
    hits = evaluate_kql(
        RULES["soc_azure_aks_cluster_admin_binding"]["query"],
        {"AKSAudit": case["rows"]},
        now=sample["now"],
    )
    assert len(hits) == 1
    assert hits[0]["RoleName"] == "cluster-admin"
    assert hits[0]["SubjectList"] == "attacker@contoso.example"


def test_phish_url_click_simulation_domain_allowlist_cannot_be_bypassed() -> None:
    query = RULES["soc_email_phish_url_click"]["query"].replace(
        "let SimulationDomains = dynamic([]);",
        'let SimulationDomains = dynamic(["sim.example.com"]);',
    )
    base_row = {
        "Timestamp": "2026-12-01T03:00:00Z",
        "AccountUpn": "jcitizen@example.com.au",
        "ActionType": "ClickAllowed",
        "Workload": "Email",
        "ThreatTypes": "Phish",
        "IsClickedThrough": False,
        "IPAddress": "192.0.2.51",
        "NetworkMessageId": "00000000-0000-0000-0000-0000000000e1",
        "ReportId": "u-1",
    }
    rows = [
        base_row | {"Url": "https://sim.example.com/train", "ReportId": "u-1"},
        base_row | {"Url": "https://click.sim.example.com./train", "ReportId": "u-2"},
        base_row | {"Url": "https://sim.example.com.evil.example/login", "ReportId": "u-3"},
        base_row | {"Url": "https://evil-sim.example.com/login", "ReportId": "u-4"},
    ]
    hits = evaluate_kql(query, {"UrlClickEvents": rows})
    assert {row["UrlDomain"] for row in hits} == {
        "sim.example.com.evil.example",
        "evil-sim.example.com",
    }


def test_auth_methods_and_cross_tenant_pretty_json_classification() -> None:
    auth_sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_identity_auth_methods_policy_changed.yaml").read_text(
            encoding="utf-8"
        )
    )
    for fragment in ("authentication strength", "Pretty-printed"):
        case = next(
            c for c in auth_sample["positive_cases"] if fragment in c["name"]
        )
        hits = evaluate_kql(
            RULES["soc_identity_auth_methods_policy_changed"]["query"],
            {"AuditLogs": case["rows"]},
            now=auth_sample["now"],
        )
        assert len(hits) == 1
        assert hits[0]["HighRisk"] is True

    xt_sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_identity_cross_tenant_access_changed.yaml").read_text(
            encoding="utf-8"
        )
    )
    xt_case = next(
        c for c in xt_sample["positive_cases"] if "Pretty-printed" in c["name"]
    )
    xt_hits = evaluate_kql(
        RULES["soc_identity_cross_tenant_access_changed"]["query"],
        {"AuditLogs": xt_case["rows"]},
        now=xt_sample["now"],
    )
    assert len(xt_hits) == 1
    assert xt_hits[0]["RiskReason"] == "Inbound MFA or device claims trusted"


def test_azure_firewall_ti_url_scheme_and_case_insensitive_allowed() -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/soc_network_azure_firewall_threat_intel.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(
        c for c in sample["positive_cases"] if "scheme-less" in c["name"]
    )
    hits = evaluate_kql(
        RULES["soc_network_azure_firewall_threat_intel"]["query"],
        case["tables"],
        now=sample["now"],
    )
    assert len(hits) == 1
    assert hits[0]["Allowed"] is True
    assert hits[0]["PrimaryUrl"] == ""
