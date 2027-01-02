"""Dual-target renderer: canonical rule YAML -> Sentinel (YAML + ARM) and Defender XDR JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from pipeline.checks.attack import SENTINEL_TO_ATTACK_TACTICS, load_attack_matrix
from pipeline.checks.kql import _split_top_level, strip_kql_comments_and_strings
from pipeline.checks.schemas import load_schema, load_yaml_file, validate_against_schema

ARM_TRIGGER_OPERATORS = {
    "gt": "GreaterThan",
    "lt": "LessThan",
    "eq": "Equal",
    "ne": "NotEqual",
}

SENTINEL_STATUS_MAP = {
    "production": "Available",
    "experimental": "Experimental",
    "deprecated": "Deprecated",
}

# Microsoft Graph v1.0 takes an ISO 8601 schedule.frequency. PT0S is Continuous (NRT).
# https://learn.microsoft.com/en-us/graph/api/resources/security-ruleschedule
XDR_PERIOD_TO_FREQUENCY = {
    "0": "PT0S",
    "1H": "PT1H",
    "3H": "PT3H",
    "12H": "PT12H",
    "24H": "P1D",
}
XDR_FREQUENCIES = set(XDR_PERIOD_TO_FREQUENCY.values())

# Canonical rules use the ATT&CK v20 matrix. Microsoft Sentinel is aligned to v18, which
# predates these ids, so rendered artefacts carry the closest v18 technique. Sentinel also
# rejects ids above T1665, so T1667 and T1672 map to the nearest accepted technique.
# https://learn.microsoft.com/en-us/azure/sentinel/mitre-coverage
ATTACK_V20_TO_V18 = {
    "T1667": "T1499",
    "T1684": "T1656",
    "T1684.001": "T1656",
    "T1684.002": "T1656",
    "T1685": "T1562.001",
    "T1685.001": "T1562.002",
    "T1685.002": "T1562.008",
    "T1685.004": "T1562.012",
    "T1685.005": "T1070.001",
    "T1685.006": "T1070.002",
    "T1686": "T1562.004",
    "T1686.001": "T1562.007",
    "T1686.002": "T1562.013",
    "T1686.003": "T1562.004",
    "T1688": "T1562.009",
    "T1689": "T1562.010",
    "T1690": "T1562.003",
}

# Query output columns that carry a strong identifier for a Defender XDR alert entity.
# https://learn.microsoft.com/en-us/graph/api/resources/security-entitymappingconfiguration
XDR_ENTITY_COLUMNS: list[tuple[str, dict[str, str]]] = [
    ("hosts", {"deviceIdColumn": "DeviceId", "nameColumn": "DeviceName"}),
    (
        "accounts",
        {
            "aadUserIdColumn": "AccountObjectId",
            "upnColumn": "AccountUpn",
            "sidColumn": "AccountSid",
            "nameColumn": "AccountName",
            "ntDomainColumn": "AccountDomain",
        },
    ),
    ("ips", {"addressColumn": "IPAddress"}),
    ("ips", {"addressColumn": "RemoteIP"}),
    ("files", {"nameColumn": "FileName", "sha1Column": "SHA1", "sha256Column": "SHA256"}),
    ("urls", {"addressColumn": "Url"}),
    ("urls", {"addressColumn": "RemoteUrl"}),
    ("mailboxes", {"primaryAddressColumn": "RecipientEmailAddress"}),
    (
        "mailMessages",
        {
            "networkMessageIdColumn": "NetworkMessageId",
            "recipientColumn": "RecipientEmailAddress",
            "senderColumn": "SenderFromAddress",
            "subjectColumn": "Subject",
        },
    ),
    ("registryValues", {"keyColumn": "RegistryKey", "valueNameColumn": "RegistryValueName"}),
]
# A mapping is only useful when the query returns one of these.
XDR_ENTITY_KEYS = {
    "hosts": {"deviceIdColumn", "nameColumn"},
    "mailMessages": {"networkMessageIdColumn"},
    "registryValues": {"keyColumn"},
}


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LET_BINDING_RE = re.compile(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.S)
_PIPE_OP_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\b(.*)$", re.S)
_WRAPPER_CALL_RE = re.compile(r"^(?:materialize|view)\s*\((.*)\)$", re.S)
_ARG_EXTREME_RE = re.compile(r"^(?:arg_max|arg_min)\s*\((.*)\)$", re.S)
_BIN_CALL_RE = re.compile(r"^(?:bin|bin_at)\s*\((.*)\)$", re.S)
_JOIN_OPTION_RE = re.compile(r"^(?:(?:kind|hint\.[A-Za-z0-9_]+)\s*=\s*\S+\s+)+", re.S)


def _strip_outer_parens(expr: str) -> str:
    """Remove redundant balanced outer parentheses from a KQL expression."""
    text = expr.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        matched = True
        for idx, ch in enumerate(text):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            if depth == 0 and idx < len(text) - 1:
                matched = False
                break
        if not matched or depth != 0:
            break
        text = text[1:-1].strip()
    return text


def _split_top_level_keyword(text: str, keywords: tuple[str, ...]) -> tuple[str, str]:
    """Split text at the first top-level occurrence of any keyword."""
    depth = 0
    i = 0
    n = len(text)
    pattern = re.compile(rf"\b(?:{'|'.join(keywords)})\b")
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            match = pattern.match(text, i)
            if match:
                return text[:i].strip(), text[match.end() :].strip()
        i += 1
    return text.strip(), ""


def _extract_column_items(
    text: str,
    *,
    allow_arg_extreme: bool = False,
    allow_bin: bool = False,
    input_columns: list[str] | None = None,
) -> list[str]:
    """Extract output column names from a comma-separated KQL clause."""
    cols: list[str] = []
    for raw in _split_top_level(text, ","):
        part = raw.strip()
        if not part:
            continue
        if "=" in part:
            # Split at the first top-level '=' so expressions like iff(a == b, ...) are safe.
            lhs, _, _ = part.partition("=")
            lhs = lhs.strip()
            if _IDENT_RE.fullmatch(lhs):
                cols.append(lhs)
                continue
        if allow_arg_extreme:
            arg_match = _ARG_EXTREME_RE.fullmatch(part)
            if arg_match:
                for arg in _split_top_level(arg_match.group(1), ","):
                    token = arg.strip()
                    if token == "*" and input_columns:
                        cols.extend(input_columns)
                    elif _IDENT_RE.fullmatch(token):
                        cols.append(token)
                continue
        if allow_bin:
            bin_match = _BIN_CALL_RE.fullmatch(part)
            if bin_match:
                first_arg = _split_top_level(bin_match.group(1), ",")[0].strip()
                if _IDENT_RE.fullmatch(first_arg):
                    cols.append(first_arg)
                continue
        if _IDENT_RE.fullmatch(part):
            cols.append(part)
    return list(dict.fromkeys(cols))


def _output_columns(query: str) -> list[str]:
    """Resolve output column names of a KQL query's final tabular statement."""
    sanitized, _ = strip_kql_comments_and_strings(query)
    statements = [s.strip() for s in _split_top_level(sanitized, ";") if s.strip()]
    lets: dict[str, str] = {}
    tabular_statements: list[str] = []
    for stmt in statements:
        let_match = _LET_BINDING_RE.match(stmt)
        if let_match:
            lets[let_match.group(1)] = let_match.group(2).strip()
        elif not re.match(r"^(?:set|declare|alias|restrict)\b", stmt):
            tabular_statements.append(stmt)
    if not tabular_statements:
        return []

    def resolve(expr: str, visiting: frozenset[str] = frozenset()) -> list[str]:
        text = _strip_outer_parens(expr)
        wrap_match = _WRAPPER_CALL_RE.fullmatch(text)
        if wrap_match:
            text = _strip_outer_parens(wrap_match.group(1))
        segments = [s.strip() for s in _split_top_level(text, "|") if s.strip()]
        if not segments:
            return []

        head = segments[0]
        cols: list[str] = []
        union_match = re.match(r"^union\b(.*)$", head, re.S)
        if union_match:
            body = re.sub(
                r"^(?:(?:kind|withsource|isfuzzy)\s*=\s*\S+\s*,?\s*)+",
                "",
                union_match.group(1).strip(),
            ).strip()
            for branch in _split_top_level(body, ","):
                for col in resolve(branch, visiting):
                    if col not in cols:
                        cols.append(col)
        elif _IDENT_RE.fullmatch(head) and head in lets and head not in visiting:
            cols = resolve(lets[head], visiting | {head})

        for seg in segments[1:]:
            op_match = _PIPE_OP_RE.match(seg)
            if not op_match:
                continue
            op = op_match.group(1).lower()
            rest = op_match.group(2).strip()
            if op == "project":
                cols = _extract_column_items(rest)
            elif op == "summarize":
                aggs, group_by = _split_top_level_keyword(rest, ("by",))
                out = _extract_column_items(group_by, allow_bin=True)
                for col in _extract_column_items(
                    aggs, allow_arg_extreme=True, input_columns=cols
                ):
                    if col not in out:
                        out.append(col)
                cols = out
            elif op == "extend":
                for col in _extract_column_items(rest):
                    if col not in cols:
                        cols.append(col)
            elif op == "distinct":
                if rest != "*":
                    cols = _extract_column_items(rest)
            elif op == "project-away":
                patterns = [p.strip() for p in _split_top_level(rest, ",") if p.strip()]
                cols = [
                    c
                    for c in cols
                    if not any(
                        c.startswith(p[:-1]) if p.endswith("*") else c == p for p in patterns
                    )
                ]
            elif op == "project-keep":
                patterns = [p.strip() for p in _split_top_level(rest, ",") if p.strip()]
                cols = [
                    c
                    for c in cols
                    if any(c.startswith(p[:-1]) if p.endswith("*") else c == p for p in patterns)
                ]
            elif op == "project-rename":
                for part in _split_top_level(rest, ","):
                    if "=" in part:
                        new_name, old_name = (x.strip() for x in part.split("=", 1))
                        cols = [new_name if c == old_name else c for c in cols]
            elif op in ("join", "lookup"):
                rhs_expr, _ = _split_top_level_keyword(
                    _JOIN_OPTION_RE.sub("", rest).strip(), ("on", "where")
                )
                for col in resolve(rhs_expr, visiting):
                    if col not in cols:
                        cols.append(col)
        return cols

    return resolve(tabular_statements[-1])


def _xdr_entity_mappings(
    query: str, entity_mappings: list[dict[str, Any]] | None = None
) -> dict[str, list[dict[str, str]]]:
    """Map returned columns to Microsoft Graph alert entities.

    Sentinel-only entity types, such as AzureResource and SecurityGroup, have no Graph
    equivalent and are left out. When a rule declares Sentinel IP, Account, File, FileHash
    or Mailbox entity mappings whose columns are returned by the query, fill in matching
    Graph entity entries that standard column names did not already cover.
    """
    columns = set(_output_columns(query))
    mappings: dict[str, list[dict[str, str]]] = {}
    for kind, fields in XDR_ENTITY_COLUMNS:
        found = {field: column for field, column in fields.items() if column in columns}
        if found and (kind not in XDR_ENTITY_KEYS or XDR_ENTITY_KEYS[kind] & set(found)):
            mappings.setdefault(kind, []).append(found)

    account_id_map = {
        "AadUserId": "aadUserIdColumn",
        "Sid": "sidColumn",
        "Name": "nameColumn",
        "NTDomain": "ntDomainColumn",
    }
    fallback_file: dict[str, str] = {}
    for mapping in entity_mappings or []:
        etype = mapping["entity_type"]
        fields_list = mapping["field_mappings"]
        if etype == "Mailbox":
            for field in fields_list:
                found = {"primaryAddressColumn": field["column_name"]}
                if (
                    field["identifier"] == "MailboxPrimaryAddress"
                    and field["column_name"] in columns
                    and found not in mappings.get("mailboxes", [])
                ):
                    mappings.setdefault("mailboxes", []).append(found)
        elif etype == "IP" and "ips" not in mappings:
            for field in fields_list:
                col = field["column_name"]
                if field["identifier"] == "Address" and col in columns:
                    mappings.setdefault("ips", []).append({"addressColumn": col})
        elif etype == "URL" and "urls" not in mappings:
            for field in fields_list:
                col = field["column_name"]
                if field["identifier"] == "Url" and col in columns:
                    mappings.setdefault("urls", []).append({"addressColumn": col})
        elif etype == "Account" and "accounts" not in mappings:
            acct: dict[str, str] = {}
            for field in fields_list:
                col = field["column_name"]
                if col not in columns:
                    continue
                graph_key = account_id_map.get(field["identifier"])
                if graph_key:
                    acct[graph_key] = col
                elif field["identifier"] == "FullName":
                    acct["upnColumn" if "upn" in col.lower() else "nameColumn"] = col
            if acct:
                mappings.setdefault("accounts", []).append(acct)
        elif etype == "File":
            for field in fields_list:
                col = field["column_name"]
                if field["identifier"] == "Name" and col in columns:
                    fallback_file["nameColumn"] = col
        elif etype == "FileHash":
            for field in fields_list:
                col = field["column_name"]
                if field["identifier"] == "Value" and col in columns:
                    low = col.lower()
                    if "sha256" in low:
                        fallback_file["sha256Column"] = col
                    elif "sha1" in low:
                        fallback_file["sha1Column"] = col

    if fallback_file:
        if "files" not in mappings:
            mappings["files"] = [fallback_file]
        elif len(mappings["files"]) == 1:
            for key, col in fallback_file.items():
                mappings["files"][0].setdefault(key, col)
    return mappings


@lru_cache(maxsize=1)
def _attack_techniques() -> dict[str, dict[str, Any]]:
    root = Path(__file__).resolve().parent.parent
    return load_attack_matrix(root / "mappings" / "mitre-attack-enterprise.json")["techniques"]


def _xdr_tactics(rule: dict[str, Any]) -> list[dict[str, Any]]:
    """Group techniques under each declared tactic they belong to, alert category first."""
    category = (rule.get("defender_xdr") or {}).get("category")
    ordered = dict.fromkeys(([category] if category else []) + rule["tactics"])
    tactics: list[dict[str, Any]] = []
    for tactic in ordered:
        shortnames = SENTINEL_TO_ATTACK_TACTICS.get(tactic, set())
        matching = [
            tech for tech in rule["techniques"]
            if shortnames & set(_attack_techniques()[tech]["tactics"])
        ]
        parents, subs = _split_techniques(_to_attack_v18(matching))
        techniques: list[dict[str, Any]] = []
        for parent in parents:
            entry: dict[str, Any] = {"technique": parent}
            children = [sub for sub in subs if sub.startswith(f"{parent}.")]
            if children:
                entry["subTechniques"] = children
            techniques.append(entry)
        if techniques:
            tactics.append({"tactic": tactic, "techniques": techniques})
    return tactics


def _to_attack_v18(techniques: list[str]) -> list[str]:
    """Translate ATT&CK v20-only ids to v18, dropping any duplicates that creates."""
    return list(dict.fromkeys(ATTACK_V20_TO_V18.get(tech, tech) for tech in techniques))


def _to_sentinel_query(query: str) -> str:
    """Use TimeGenerated, the documented Azure Monitor time column, instead of Timestamp.

    Preserves string literals, line comments and dynamic property access (`.Timestamp`) so
    values such as Entra ID operation names are never altered.
    """
    text = query.strip()
    out: list[str] = []
    i = 0
    n = len(text)
    last_token = ""
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(text[i:end])
            i = end
            continue
        if text[i : i + 3] == "```":
            end = text.find("```", i + 3)
            end = n if end == -1 else end + 3
            out.append(text[i:end])
            last_token = '"""'
            i = end
            continue
        if ch == "@" and i + 1 < n and text[i + 1] in ("'", '"'):
            quote = text[i + 1]
            start = i
            i += 2
            while i < n:
                if text[i] == quote:
                    if i + 1 < n and text[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(text[start:i])
            last_token = quote
            continue
        if ch in ("'", '"'):
            quote = ch
            start = i
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    break
                i += 1
            out.append(text[start:i])
            last_token = quote
            continue
        if text[i : i + 2] == "..":
            out.append("..")
            last_token = ".."
            i += 2
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            ident = text[start:i]
            if ident == "Timestamp" and last_token != ".":
                out.append("TimeGenerated")
            else:
                out.append(ident)
            last_token = ident
            continue
        out.append(ch)
        if not ch.isspace():
            last_token = ch
        i += 1
    return "".join(out)


def _split_techniques(techniques: list[str]) -> tuple[list[str], list[str]]:
    """Split ATT&CK IDs into parent techniques (Txxxx) and sub-techniques (Txxxx.yyy)."""
    parents: list[str] = []
    subs: list[str] = []
    for tech in techniques:
        if "." in tech:
            subs.append(tech)
            parent = tech.split(".", 1)[0]
            if parent not in parents:
                parents.append(parent)
        elif tech not in parents:
            parents.append(tech)
    return parents, subs


def _format_enriched_description(rule: dict[str, Any]) -> str:
    """Append ISM controls and advisory IDs cleanly to the rule description."""
    parts = [rule["description"].strip()]
    ism = rule.get("ism_controls") or []
    advs = rule.get("advisories") or []
    if ism:
        parts.append(f"ISM controls: {', '.join(ism)}.")
    if advs:
        parts.append(f"Advisories: {', '.join(advs)}.")
    return " ".join(parts)


def render_sentinel_yaml(rule: dict[str, Any]) -> dict[str, Any]:
    """Render a canonical rule to Microsoft Sentinel scheduled analytics rule YAML mapping."""
    out: dict[str, Any] = {
        "id": rule["id"],
        "name": rule["name"],
        "description": _format_enriched_description(rule),
        "severity": rule["severity"],
        "status": SENTINEL_STATUS_MAP.get(rule["status"], "Available"),
        "kind": "Scheduled",
        # Importers such as Drover treat a missing value as enabled.
        "enabled": False,
        "queryFrequency": rule["query_frequency"],
        "queryPeriod": rule["query_period"],
        "triggerOperator": rule.get("trigger_operator", "gt"),
        "triggerThreshold": rule.get("trigger_threshold", 0),
        "tactics": list(rule["tactics"]),
        "relevantTechniques": _to_attack_v18(rule["techniques"]),
        "query": _to_sentinel_query(rule["query"]) + "\n",
        "version": rule.get("version", "1.0.0"),
    }

    connectors = rule.get("required_data_connectors")
    if connectors:
        out["requiredDataConnectors"] = [
            {
                "connectorId": c["connector_id"],
                "dataTypes": list(c["data_types"]),
            }
            for c in connectors
        ]

    entity_mappings = rule.get("entity_mappings")
    if entity_mappings:
        out["entityMappings"] = [
            {
                "entityType": em["entity_type"],
                "fieldMappings": [
                    {
                        "identifier": fm["identifier"],
                        "columnName": fm["column_name"],
                    }
                    for fm in em["field_mappings"]
                ],
            }
            for em in entity_mappings
        ]

    if rule.get("custom_details"):
        out["customDetails"] = dict(rule["custom_details"])
    if rule.get("event_grouping"):
        out["eventGroupingSettings"] = {"aggregationKind": rule["event_grouping"]}

    return out


def render_sentinel_arm(rule: dict[str, Any]) -> dict[str, Any]:
    """Render a canonical rule to a deployable Microsoft Sentinel ARM template."""
    parents, subs = _split_techniques(_to_attack_v18(rule["techniques"]))
    trigger_op = ARM_TRIGGER_OPERATORS[rule.get("trigger_operator", "gt")]
    enabled = rule["status"] == "production"

    properties: dict[str, Any] = {
        "displayName": rule["name"],
        "description": _format_enriched_description(rule),
        "severity": rule["severity"],
        "enabled": enabled,
        "query": _to_sentinel_query(rule["query"]),
        "queryFrequency": rule["query_frequency"],
        "queryPeriod": rule["query_period"],
        "triggerOperator": trigger_op,
        "triggerThreshold": rule.get("trigger_threshold", 0),
        "suppressionDuration": "PT5H",
        "suppressionEnabled": False,
        "tactics": list(rule["tactics"]),
        "techniques": parents,
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": "PT5H",
                "matchingMethod": "AllEntities",
                "groupByEntities": [],
                "groupByAlertDetails": [],
                "groupByCustomDetails": [],
            },
        },
        "eventGroupingSettings": {
            "aggregationKind": rule.get("event_grouping", "SingleAlert"),
        },
    }
    if subs:
        properties["subTechniques"] = subs
    if rule.get("custom_details"):
        properties["customDetails"] = dict(rule["custom_details"])

    entity_mappings = rule.get("entity_mappings")
    if entity_mappings:
        properties["entityMappings"] = [
            {
                "entityType": em["entity_type"],
                "fieldMappings": [
                    {
                        "identifier": fm["identifier"],
                        "columnName": fm["column_name"],
                    }
                    for fm in em["field_mappings"]
                ],
            }
            for em in entity_mappings
        ]

    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspace": {
                "type": "string",
                "metadata": {
                    "description": (
                        "Name of the Log Analytics workspace where Microsoft Sentinel is enabled."
                    )
                },
            }
        },
        "resources": [
            {
                "id": (
                    "[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', "
                    "parameters('workspace'), 'Microsoft.SecurityInsights'), "
                    f"'/alertRules/{rule['id']}')]"
                ),
                "name": (
                    f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/{rule['id']}')]"
                ),
                "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                "kind": "Scheduled",
                "apiVersion": "2023-11-01",
                "properties": properties,
            }
        ],
    }


def render_defender_xdr(rule: dict[str, Any]) -> dict[str, Any]:
    """Render a canonical rule to a Microsoft Graph security detectionRule JSON payload."""
    xdr_cfg = rule.get("defender_xdr") or {}
    frequency = XDR_PERIOD_TO_FREQUENCY.get(xdr_cfg.get("period", ""), rule["query_frequency"])
    if frequency not in XDR_FREQUENCIES:
        raise ValueError(f"{rule['name']}: Defender XDR cannot run a rule every {frequency}")
    default_rec = (
        "Investigate the impacted device or account in Microsoft Defender XDR, verify whether "
        "the activity matches authorised administration, and review linked ASD/ACSC guidance."
    )
    rec = xdr_cfg.get("recommended_actions") or default_rec
    ism = rule.get("ism_controls") or []
    advs = rule.get("advisories") or []
    suffix_bits: list[str] = []
    if ism:
        suffix_bits.append(f"ISM controls: {', '.join(ism)}")
    if advs:
        suffix_bits.append(f"Advisories: {', '.join(advs)}")
    if suffix_bits:
        rec = f"{rec.rstrip('.')} ({'; '.join(suffix_bits)})."

    return {
        "@odata.type": "#microsoft.graph.security.detectionRule",
        "id": rule["id"],
        "displayName": rule["name"],
        "description": _format_enriched_description(rule),
        "status": "enabled" if rule["status"] == "production" else "disabled",
        "queryCondition": {
            "queryText": rule["query"].strip(),
        },
        "schedule": {
            "frequency": frequency,
        },
        "detectionAction": {
            "alertTemplate": {
                "title": rule["name"],
                "description": _format_enriched_description(rule),
                "severity": rule["severity"].lower(),
                "recommendedActions": rec,
                "tactics": _xdr_tactics(rule),
                "entityMappings": _xdr_entity_mappings(
                    rule["query"], rule.get("entity_mappings")
                ),
            },
        },
    }


def _sync_output(path: Path, expected_text: str, repo_root: Path, check_only: bool) -> list[str]:
    if check_only:
        if not path.exists() or path.read_text(encoding="utf-8") != expected_text:
            rel = path.relative_to(repo_root).as_posix()
            return [f"{rel}: out of date (run python -m pipeline.render)"]
        return []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(expected_text, encoding="utf-8")
    return []


def render_all(repo_root: Path, check_only: bool = False) -> list[str]:
    """Render all canonical rules (or verify rendered files match and validate in check mode)."""
    errors: list[str] = []
    rules_dir = repo_root / "detections" / "rules"
    sentinel_yaml_dir = repo_root / "detections" / "sentinel" / "yaml"
    sentinel_arm_dir = repo_root / "detections" / "sentinel" / "arm"
    xdr_dir = repo_root / "detections" / "defender-xdr"

    sentinel_validator = load_schema(repo_root / "schemas" / "sentinel-rule.schema.json")
    xdr_validator = load_schema(repo_root / "schemas" / "defender-xdr-rule.schema.json")

    rule_files = (
        sorted(list(rules_dir.glob("*.yaml")) + list(rules_dir.glob("*.yml")))
        if rules_dir.exists()
        else []
    )

    expected_sentinel_yaml: set[Path] = set()
    expected_sentinel_arm: set[Path] = set()
    expected_xdr: set[Path] = set()

    for rule_file in rule_files:
        slug = rule_file.stem
        rule, load_err = load_yaml_file(rule_file)
        if load_err or rule is None:
            errors.append(load_err or f"{rule_file}: empty rule")
            continue

        targets = set(rule.get("targets", []))

        if "sentinel" in targets:
            s_yaml_obj = render_sentinel_yaml(rule)
            s_ctx = f"sentinel/yaml/{slug}.yaml"
            errors.extend(validate_against_schema(s_yaml_obj, sentinel_validator, s_ctx))
            s_yaml_text = yaml.safe_dump(
                s_yaml_obj, sort_keys=False, allow_unicode=False, width=100
            )
            s_yaml_path = sentinel_yaml_dir / f"{slug}.yaml"
            expected_sentinel_yaml.add(s_yaml_path)
            errors.extend(_sync_output(s_yaml_path, s_yaml_text, repo_root, check_only))

            s_arm_obj = render_sentinel_arm(rule)
            s_arm_text = json.dumps(s_arm_obj, indent=2, ensure_ascii=True) + "\n"
            s_arm_path = sentinel_arm_dir / f"{slug}.json"
            expected_sentinel_arm.add(s_arm_path)
            errors.extend(_sync_output(s_arm_path, s_arm_text, repo_root, check_only))

        if "defender_xdr" in targets:
            xdr_obj = render_defender_xdr(rule)
            errors.extend(
                validate_against_schema(xdr_obj, xdr_validator, f"defender-xdr/{slug}.json")
            )
            xdr_text = json.dumps(xdr_obj, indent=2, ensure_ascii=True) + "\n"
            xdr_path = xdr_dir / f"{slug}.json"
            expected_xdr.add(xdr_path)
            errors.extend(_sync_output(xdr_path, xdr_text, repo_root, check_only))

    # Detect stale rendered files when checking
    for folder, expected, pattern in [
        (sentinel_yaml_dir, expected_sentinel_yaml, "*.yaml"),
        (sentinel_arm_dir, expected_sentinel_arm, "*.json"),
        (xdr_dir, expected_xdr, "*.json"),
    ]:
        if folder.exists():
            for existing in sorted(folder.glob(pattern)):
                if existing not in expected:
                    if check_only:
                        errors.append(
                            f"{existing.relative_to(repo_root).as_posix()}: stale rendered file"
                        )
                    else:
                        existing.unlink()

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render canonical detection rules to Sentinel and Defender XDR formats."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Repository root.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify rendered outputs exist, match canonical rules and pass schema validation.",
    )
    args = parser.parse_args(argv)
    errors = render_all(args.root.resolve(), check_only=args.check)
    if errors:
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    mode = "verified" if args.check else "rendered"
    print(f"Dual-target detection outputs {mode} successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
