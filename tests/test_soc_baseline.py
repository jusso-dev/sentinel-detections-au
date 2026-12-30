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
PACKS = ("identity", "endpoint", "email", "m365", "azure", "network", "health", "devops")
PACKS = ("identity", "endpoint", "email", "m365", "azure", "network", "health", "ad")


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
