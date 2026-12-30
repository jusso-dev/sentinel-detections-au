"""Tests for the workload identity rules and the format features they use."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest
import yaml

from pipeline.kql_harness import _case_tables, evaluate_kql
from pipeline.render import render_sentinel_arm, render_sentinel_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES = {
    path.stem: yaml.safe_load(path.read_text(encoding="utf-8"))
    for path in sorted((REPO_ROOT / "detections" / "rules").glob("workload_*.yaml"))
}
SCENARIOS = {
    "risk", "credential", "grant", "location", "resource", "owner", "rbac",
    "spray", "bruteforce", "tisignin", "tiactivity", "disabled", "probing",
    "riskongoing", "newcredential", "blocked", "dormant", "graphwrite", "score", "replay",
    "volume", "useragent", "graphlocation",
}


def _hits(slug: str, case: dict, now: str) -> list[dict]:
    return evaluate_kql(RULES[slug]["query"], _case_tables(case, ""), now)


@pytest.mark.parametrize("slug", RULES)
def test_every_alert_has_its_entity_and_custom_detail_columns(slug: str) -> None:
    rule = RULES[slug]
    columns = set(rule["custom_details"].values()) | {
        field["column_name"] for em in rule["entity_mappings"] for field in em["field_mappings"]
    }
    sample = yaml.safe_load(
        (REPO_ROOT / "tests" / "sample_data" / f"{slug}.yaml").read_text(encoding="utf-8")
    )
    for case in sample["positive_cases"]:
        hits = _hits(slug, case, sample["now"])
        assert len(hits) == 1, case["name"]
        assert columns <= set(hits[0]), case["name"]


@pytest.mark.parametrize("slug", RULES)
def test_exempt_samples_would_alert_without_the_watchlist(slug: str) -> None:
    sample = yaml.safe_load(
        (REPO_ROOT / "tests" / "sample_data" / f"{slug}.yaml").read_text(encoding="utf-8")
    )
    exempt = [c for c in sample["negative_cases"] if c["name"].startswith(("Exempt", "Approved"))]
    assert exempt
    for case in exempt:
        tables = {k: v for k, v in case["tables"].items() if k != "WorkloadIdentities"}
        assert _hits(slug, {"tables": tables}, sample["now"]), case["name"]


def test_each_rule_has_its_own_exemption_keyword() -> None:
    used = [s for rule in RULES.values() for s in SCENARIOS if f'!has "{s}"' in rule["query"]]
    assert sorted(used) == sorted(SCENARIOS)


def test_queries_fit_the_sentinel_length_limit() -> None:
    assert all(len(rule["query"]) < 10_000 for rule in RULES.values())


def test_watchlist_template_has_the_columns_the_rules_read() -> None:
    path = REPO_ROOT / "deploy" / "watchlists" / "WorkloadIdentities.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        header = set(next(csv.reader(handle)))
    read = {"AppId", "AppObjectId", "ServicePrincipalId", "Tier", "Owners", "ExemptRules"}
    assert read <= header
    for rule in RULES.values():
        assert all(f'column_ifexists("{column}"' in rule["query"] for column in read)


def test_custom_details_and_event_grouping_are_rendered() -> None:
    rule = RULES["workload_credential_added"]
    rendered = render_sentinel_yaml(rule)
    properties = render_sentinel_arm(rule)["resources"][0]["properties"]
    assert rendered["customDetails"] == properties["customDetails"] == rule["custom_details"]
    assert rendered["eventGroupingSettings"] == {"aggregationKind": "AlertPerResult"}
    assert properties["eventGroupingSettings"] == {"aggregationKind": "AlertPerResult"}
