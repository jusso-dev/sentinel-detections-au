"""Regression tests for hardened AI attack detection rules."""

from __future__ import annotations

from pathlib import Path

import yaml

from pipeline.kql_harness import evaluate_kql

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_rule(stem: str) -> dict:
    return yaml.safe_load(
        (REPO_ROOT / "detections" / "rules" / f"{stem}.yaml").read_text(encoding="utf-8")
    )


def test_vite_public_network_domain_allowlist_cannot_be_bypassed() -> None:
    rule = _load_rule("ai_attack_vite_public_network")
    query = rule["query"].replace(
        "let ApprovedDomains = dynamic([]);",
        'let ApprovedDomains = dynamic(["mirror.contoso.example"]);',
    )
    base_row = {
        "TimeGenerated": "2026-12-20T03:20:00Z",
        "DeviceId": "00000000-0000-0000-0000-0000000000e1",
        "DeviceName": "dev-au-02.contoso.example",
        "ActionType": "ConnectionSuccess",
        "InitiatingProcessFileName": "node.exe",
        "InitiatingProcessCommandLine": (
            "node C:\\src\\app\\node_modules\\vite\\bin\\vite.js --host"
        ),
        "InitiatingProcessAccountName": "dev.user",
        "InitiatingProcessAccountDomain": "contoso",
        "RemotePort": 443,
        "RemoteIPType": "Public",
    }
    rows = [
        base_row | {"RemoteIP": "198.51.100.1", "RemoteUrl": "https://mirror.contoso.example/pkg"},
        base_row
        | {"RemoteIP": "198.51.100.2", "RemoteUrl": "https://cdn.mirror.contoso.example./pkg"},
        base_row
        | {"RemoteIP": "198.51.100.3", "RemoteUrl": "https://a.b.githubusercontent.com/file.js"},
        base_row
        | {"RemoteIP": "198.51.100.4", "RemoteUrl": "https://github.com.evil.example/c2"},
        base_row
        | {
            "RemoteIP": "198.51.100.5",
            "RemoteUrl": "https://evil.example/mirror.contoso.example/stage",
        },
        base_row
        | {"RemoteIP": "198.51.100.6", "RemoteUrl": "https://evil-github.com/upload"},
    ]
    hits = evaluate_kql(
        query,
        {"DeviceNetworkEvents": rows, "ThreatIntelIndicators": []},
        now="2026-12-20T04:00:00Z",
    )
    assert {row["RemoteIP"] for row in hits} == {
        "198.51.100.4",
        "198.51.100.5",
        "198.51.100.6",
    }


def test_framework_file_artifacts_clears_hash_algorithm_when_sha256_empty() -> None:
    rule = _load_rule("ai_attack_framework_file_artifacts")
    rows = [
        {
            "Timestamp": "2026-12-01T03:05:00Z",
            "DeviceId": "00000000-0000-0000-0000-0000000000d1",
            "DeviceName": "ws-au-01.contoso.example",
            "ActionType": "FileDeleted",
            "FileName": "hexstrike_server.py",
            "FolderPath": "/home/jcitizen/.local/share/hexstrike/hexstrike_server.py",
            "SHA256": "",
            "InitiatingProcessAccountName": "jcitizen",
            "InitiatingProcessAccountDomain": "contoso",
            "InitiatingProcessFileName": "rm",
            "InitiatingProcessCommandLine": "rm -rf ~/.local/share/hexstrike",
            "ReportId": 2,
        },
        {
            "Timestamp": "2026-12-01T03:06:00Z",
            "DeviceId": "00000000-0000-0000-0000-0000000000d1",
            "DeviceName": "ws-au-01.contoso.example",
            "ActionType": "FileCreated",
            "FileName": "artex-probe.txt",
            "FolderPath": "C:\\ProgramData\\artx\\artex-probe.txt",
            "SHA256": "0000000000000000000000000000000000000000000000000000000000000001",
            "InitiatingProcessAccountName": "jcitizen",
            "InitiatingProcessAccountDomain": "contoso",
            "InitiatingProcessFileName": "node.exe",
            "InitiatingProcessCommandLine": "node.exe index.js",
            "ReportId": 3,
        },
    ]
    hits = evaluate_kql(rule["query"], {"DeviceFileEvents": rows})
    by_file = {row["FileName"]: row for row in hits}
    assert by_file["hexstrike_server.py"]["HashAlgorithm"] == ""
    assert by_file["artex-probe.txt"]["HashAlgorithm"] == "SHA256"


def test_web_api_recon_prefers_original_request_uri_with_args_on_azure_diagnostics() -> None:
    rule = _load_rule("ai_attack_web_api_recon_harvesting")
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/ai_attack_web_api_recon_harvesting.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(
        c for c in sample["positive_cases"] if "originalRequestUriWithArgs_s" in c["name"]
    )
    hits = evaluate_kql(rule["query"], case["tables"], now=sample["now"])
    assert len(hits) == 1
    assert hits[0]["DistinctTargets"] == 4
    assert hits[0]["Success200"] == 3


def test_vite_cve_probe_detects_double_encoded_query_on_azure_diagnostics() -> None:
    rule = _load_rule("ai_attack_vite_cve_2026_140097_probes")
    sample = yaml.safe_load(
        (REPO_ROOT / "tests/sample_data/ai_attack_vite_cve_2026_140097_probes.yaml").read_text(
            encoding="utf-8"
        )
    )
    case = next(
        c for c in sample["positive_cases"] if "originalRequestUriWithArgs_s" in c["name"]
    )
    hits = evaluate_kql(rule["query"], case["tables"], now=sample["now"])
    assert len(hits) == 1
    assert "originalRequestUriWithArgs_s" not in hits[0]
    assert "%253a" in hits[0]["RequestUri"].lower()
