"""Check the actual archive a Defender operator downloads."""

import csv
import io
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

from pipeline.defender_imports import build_imports

ROOT = Path(__file__).resolve().parents[1]
ARM = ROOT / "detections/sentinel/arm"
XDR = ROOT / "detections/defender-xdr"


def test_defender_import_archive(tmp_path):
    output = tmp_path / "bundle.zip"
    build_imports(ROOT, output)
    with ZipFile(output) as archive:
        rows = list(csv.DictReader(io.StringIO(archive.read("rules.csv").decode())))
        assert len(rows) == len({row["id"] for row in rows}) == len(list(ARM.glob("*.json")))
        assert {r["rule"] for r in rows} == {path.stem for path in ARM.glob("*.json")}
        assert archive.read("bicepconfig.json") == (ROOT / "bicepconfig.json").read_bytes()
        assert archive.read("README.md")
        assert {r["rule"] for r in rows if r["native_review"] == "Review event columns"} == {
            "ai_attack_mcp_llm_api_with_recon_tools",
            "ai_attack_mcp_multi_tool_orchestration",
            "ai_attack_mcp_shell_feedback_loop",
            "soc_endpoint_multi_stage_alerts",
        }

        for path in {row["analytics"] for row in rows}:
            template = json.loads(archive.read(path))
            assert set(template["parameters"]) == {"workspace"}
            resources = template["resources"]
            assert 1 <= len(resources) <= 50
            selected = [row for row in rows if row["analytics"] == path]
            for row, resource in zip(selected, resources, strict=True):
                original = json.loads((ARM / (row["rule"] + ".json")).read_text())["resources"][0]
                assert row["id"] in original["name"] and row["id"] in original["id"]
                assert row["display_name"] == original["properties"]["displayName"]
                original["properties"]["enabled"] = False
                original["apiVersion"] = "2025-10-01-preview"
                assert resource == original
                assert resource["properties"]["enabled"] is False

        for path in {row["repositories"] for row in rows} - {""}:
            source = archive.read(path).decode()
            data = f"data/{Path(path).stem}.json"
            assert f"loadJsonContent('../{data}')" in source
            assert "var enabledIds = []" in source
            assert "contains(enabledIds, rule.id) ? 'enabled' : 'disabled'" in source
            assert "Microsoft.Security/detectionRules@2026-06-01-preview" in source
            candidates = json.loads(archive.read(data))
            selected = [row for row in rows if row["repositories"] == path]
            for row, candidate in zip(selected, candidates, strict=True):
                original = json.loads((XDR / (row["rule"] + ".json")).read_text())
                assert candidate["id"] == original["id"] == row["id"]
                for field in ("displayName", "schedule", "queryCondition"):
                    assert candidate[field] == original[field]
                assert "status" not in candidate
                assert set(candidate["detectionAction"]) == {"alertTemplate"}
                alert = candidate["detectionAction"]["alertTemplate"]
                assert len(alert["tactics"]) == 1
                mappings = alert["entityMappings"]
                assert mappings.keys() & {"hosts", "accounts", "mailboxes"}
                for group, entries in mappings.items():
                    (entry,) = entries
                    assert entry["id"] == group and len(entry) == 2
                    assert group not in {"mailMessages", "registryValues"}


def test_selection_replaces_previous_archive_and_rejects_unknown_rules(tmp_path):
    output = tmp_path / "pilot.zip"
    build_imports(ROOT, output, {"soc_endpoint_clickfix_paste"})
    with ZipFile(output) as archive:
        assert "repositories/endpoint.bicep" in archive.namelist()
    build_imports(ROOT, output, {"soc_endpoint_multi_stage_alerts"})
    with ZipFile(output) as archive:
        assert set(archive.namelist()) == {
            "README.md",
            "rules.csv",
            "analytics/endpoint-workspace-01.json",
        }
    with pytest.raises(ValueError, match="unknown selection"):
        build_imports(ROOT, output, {"unknown"})
