"""Offline checks for the Repositories pilot and interactive lake hunt."""

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_repositories_pilot_starts_disabled_and_uses_existing_definitions():
    template = ROOT / "deploy/custom-detections/endpoint.bicep"
    source = template.read_text()
    assert "var enabledIds = []" in source
    assert "contains(enabledIds, rule.id) ? 'enabled' : 'disabled'" in source
    assert "queryCondition: rule.queryCondition" in source
    assert "rule.status" not in source
    ids = set()
    for relative in re.findall(r"loadJsonContent\('([^']+)'\)", source):
        path = template.parent / relative
        rule = json.loads(path.read_text())
        assert (ROOT / "detections/sentinel/arm" / path.name).is_file()
        query = rule["queryCondition"]["queryText"]
        assert "Timestamp" in query and "ReportId" in query
        assert "DeviceId" in query or "AccountObjectId" in query
        assert "TimeGenerated" not in query and "ThreatIntelIndicators" not in query
        assert rule["id"] not in ids
        ids.add(rule["id"])
    assert len(ids) == 14


def test_lake_hunt():
    hunt = yaml.safe_load((ROOT / "hunting/data-lake/soc_hunt_oauth_read_spike.yaml").read_text())
    assert set(hunt["tables"]) == {"AADNonInteractiveUserSignInLogs", "MicrosoftGraphActivityLogs"}
    assert all(table in hunt["query"] for table in hunt["tables"])
    assert "ThreatIntelIndicators" not in hunt["query"]
