"""Unit tests for the datatable-based KQL test harness."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from pipeline.kql_harness import evaluate_kql, render_datatable_kql, run_harness

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_evaluate_kql_where_and_project() -> None:
    query = """
    DeviceProcessEvents
    | where FileName =~ "powershell.exe"
    | where ProcessCommandLine has_any ("-enc", "-encodedcommand")
    | where not(InitiatingProcessFileName in~ ("ccmexec.exe", "intunemanagementextension.exe"))
    | project DeviceName, FileName
    """
    rows = [
        {
            "DeviceName": "ws-01",
            "FileName": "POWERSHELL.EXE",
            "InitiatingProcessFileName": "cmd.exe",
            "ProcessCommandLine": "powershell.exe -enc SQBFAFgA",
        },
        {
            "DeviceName": "ws-02",
            "FileName": "powershell.exe",
            "InitiatingProcessFileName": "IntuneManagementExtension.exe",
            "ProcessCommandLine": "powershell.exe -enc SQBFAFgA",
        },
    ]
    hits = evaluate_kql(query, {"DeviceProcessEvents": rows})
    assert hits == [{"DeviceName": "ws-01", "FileName": "POWERSHELL.EXE"}]


def test_evaluate_kql_summarize_countif_and_make_set() -> None:
    query = """
    CommonSecurityLog
    | where DeviceVendor =~ "Fortinet"
    | summarize Fails = countif(DeviceAction has "fail"), Wins = countif(DeviceAction has "ok"),
        Users = make_set(DestinationUserName, 5) by SourceIP
    | where Fails >= 2 and Wins >= 1
    | extend User = tostring(Users[0])
    | project SourceIP, Fails, Wins, User
    """
    rows = [
        {
            "DeviceVendor": "Fortinet",
            "DeviceAction": "ssl-login-fail",
            "SourceIP": "203.0.113.1",
            "DestinationUserName": "alice",
        },
        {
            "DeviceVendor": "Fortinet",
            "DeviceAction": "ssl-login-fail",
            "SourceIP": "203.0.113.1",
            "DestinationUserName": "alice",
        },
        {
            "DeviceVendor": "Fortinet",
            "DeviceAction": "ssl-login-ok",
            "SourceIP": "203.0.113.1",
            "DestinationUserName": "alice",
        },
        {
            "DeviceVendor": "Fortinet",
            "DeviceAction": "ssl-login-fail",
            "SourceIP": "203.0.113.2",
            "DestinationUserName": "bob",
        },
    ]
    hits = evaluate_kql(query, {"CommonSecurityLog": rows})
    assert hits == [{"SourceIP": "203.0.113.1", "Fails": 2, "Wins": 1, "User": "alice"}]


def test_render_datatable_kql_wraps_query() -> None:
    kql = render_datatable_kql(
        "DeviceProcessEvents",
        [{"DeviceName": "ws-01", "ReportId": 42}],
        'DeviceProcessEvents | where DeviceName == "ws-01"',
    )
    assert kql.startswith("let DeviceProcessEvents = datatable(DeviceName:string, ReportId:long)")
    assert '"ws-01", 42' in kql


def test_syncjacking_datatables_supply_audit_fields_and_typed_expiry() -> None:
    path = REPO_ROOT / "tests/sample_data/soc_identity_syncjacking_source_anchor.yaml"
    sample = yaml.safe_load(path.read_text())
    for case in sample["positive_cases"] + sample["negative_cases"]:
        tables = case.get("tables") or {sample["table"]: case["rows"]}
        query = render_datatable_kql("AuditLogs", tables["AuditLogs"], "AuditLogs | take 1")
        for column in (
            "TimeGenerated:datetime",
            "OperationName:string",
            "Result:string",
            "ResultReason:string",
            "AdditionalDetails:dynamic",
            "InitiatedBy:dynamic",
            "TargetResources:dynamic",
        ):
            assert column in query.splitlines()[0], case["name"]
        if "ThreatIntelIndicators" in tables:
            ti = render_datatable_kql(
                "ThreatIntelIndicators", tables["ThreatIntelIndicators"], "ThreatIntelIndicators"
            )
            assert "ValidUntil:datetime" in ti.splitlines()[0]


def test_all_repository_rules_pass_kql_harness() -> None:
    assert run_harness(REPO_ROOT) == []


@pytest.mark.parametrize(
    ("text", "needle", "expected"),
    [
        ("powershell.exe -enc SQBF", "-enc", True),
        ("powershell.exe -EncodedCommand SQBF", "-enc", False),
        ("7z.exe a -pSecret x.7z", " -p", False),
        ("curl https://example.com", "https://", True),
        ("North America", "amer", False),
        ("a_shadow_copy", "shadow", True),
    ],
)
def test_has_matches_whole_terms(text: str, needle: str, expected: bool) -> None:
    rows = [{"Text": text}]
    assert bool(evaluate_kql(f'T | where Text has "{needle}"', {"T": rows})) is expected


# Semantics below follow the KQL reference on Microsoft Learn:
# https://learn.microsoft.com/en-us/kusto/query/


def _scalar(expr: str) -> Any:
    return evaluate_kql(f"print R = {expr}", {})[0]["R"]


JOIN_X = [
    {"Key": "a", "Value1": 1},
    {"Key": "b", "Value1": 2},
    {"Key": "b", "Value1": 3},
    {"Key": "k", "Value1": 5},
    {"Key": "c", "Value1": 4},
]
JOIN_Y = [
    {"Key": "b", "Value2": 10},
    {"Key": "c", "Value2": 20},
    {"Key": "c", "Value2": 30},
    {"Key": "d", "Value2": 40},
    {"Key": "k", "Value2": 50},
]


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("kind=inner", [("b", 2, 10), ("b", 3, 10), ("k", 5, 50), ("c", 4, 20), ("c", 4, 30)]),
        ("", [("b", 2, 10), ("k", 5, 50), ("c", 4, 20), ("c", 4, 30)]),
        (
            "kind=leftouter",
            [
                ("a", 1, None),
                ("b", 2, 10),
                ("b", 3, 10),
                ("k", 5, 50),
                ("c", 4, 20),
                ("c", 4, 30),
            ],
        ),
        (
            "kind=rightouter",
            [
                ("b", 2, 10),
                ("b", 3, 10),
                ("k", 5, 50),
                ("c", 4, 20),
                ("c", 4, 30),
                (None, None, 40),
            ],
        ),
        (
            "kind=fullouter",
            [
                ("a", 1, None),
                ("b", 2, 10),
                ("b", 3, 10),
                ("k", 5, 50),
                ("c", 4, 20),
                ("c", 4, 30),
                (None, None, 40),
            ],
        ),
    ],
)
def test_join_kinds_that_keep_both_sides(kind: str, expected: list[tuple[Any, ...]]) -> None:
    hits = evaluate_kql(f"X | join {kind} Y on Key", {"X": JOIN_X, "Y": JOIN_Y})
    assert [(r["Key"], r["Value1"], r["Value2"]) for r in hits] == expected
    # The right key keeps its name with a numeric suffix, as Kusto does.
    assert all(set(r) == {"Key", "Value1", "Key1", "Value2"} for r in hits)


@pytest.mark.parametrize(
    ("kind", "column", "expected"),
    [
        ("leftsemi", "Value1", [2, 3, 5, 4]),
        ("leftanti", "Value1", [1]),
        ("rightsemi", "Value2", [10, 20, 30, 50]),
        ("rightanti", "Value2", [40]),
    ],
)
def test_join_kinds_that_keep_one_side(kind: str, column: str, expected: list[int]) -> None:
    hits = evaluate_kql(f"X | join kind={kind} Y on Key", {"X": JOIN_X, "Y": JOIN_Y})
    assert [r[column] for r in hits] == expected
    assert all(set(r) == {"Key", column} for r in hits)


def test_join_subquery_right_side_and_left_right_keys() -> None:
    query = """
    SigninLogs
    | join kind=inner (
        AuditLogs
        | where Op has "consent"
        | project Actor, Op, TimeGenerated
    ) on $left.UserPrincipalName == $right.Actor, TimeGenerated
    | project UserPrincipalName, Op, TimeGenerated, TimeGenerated1
    """
    tables = {
        "SigninLogs": [
            {"UserPrincipalName": "a@x", "TimeGenerated": "2026-12-01T00:00:00Z"},
            {"UserPrincipalName": "b@x", "TimeGenerated": "2026-12-01T00:00:00Z"},
        ],
        "AuditLogs": [
            {
                "Actor": "a@x",
                "Op": "Consent to application",
                "TimeGenerated": "2026-12-01T00:00:00Z",
            },
            {"Actor": "b@x", "Op": "Add user", "TimeGenerated": "2026-12-01T00:00:00Z"},
        ],
    }
    assert evaluate_kql(query, tables) == [
        {
            "UserPrincipalName": "a@x",
            "Op": "Consent to application",
            "TimeGenerated": "2026-12-01T00:00:00Z",
            "TimeGenerated1": "2026-12-01T00:00:00Z",
        }
    ]


def test_join_suffix_skips_names_already_taken() -> None:
    left = [{"Id": 1, "Name": "l", "Name1": "taken"}]
    right = [{"Id": 1, "Name": "r"}]
    hits = evaluate_kql("L | join kind=inner R on Id", {"L": left, "R": right})
    assert hits == [{"Id": 1, "Name": "l", "Name1": "taken", "Id1": 1, "Name2": "r"}]


def test_lookup_defaults_to_leftouter_and_keeps_keys_once() -> None:
    tables = {
        "Events": [{"User": "a", "N": 1}, {"User": "b", "N": 2}],
        "Info": [{"User": "a", "Dept": "IT", "N": 9}],
    }
    assert evaluate_kql("Events | lookup Info on User", tables) == [
        {"User": "a", "N": 1, "Dept": "IT", "N1": 9},
        {"User": "b", "N": 2, "Dept": None, "N1": None},
    ]
    inner = evaluate_kql("Events | lookup kind=inner (Info) on $left.User == $right.User", tables)
    assert [r["User"] for r in inner] == ["a"]


def test_order_by_keys_directions_and_nulls() -> None:
    rows = [
        {"A": 1, "B": "x"},
        {"A": 2, "B": "y"},
        {"A": None, "B": "z"},
        {"A": 2, "B": "w"},
    ]
    desc = evaluate_kql("T | order by A desc, B asc | project B", {"T": rows})
    assert [r["B"] for r in desc] == ["w", "y", "x", "z"]
    asc = evaluate_kql("T | sort by A asc | project B", {"T": rows})
    assert [r["B"] for r in asc] == ["z", "x", "y", "w"]
    # Without a direction KQL sorts descending, nulls last.
    assert [r["B"] for r in evaluate_kql("T | order by A, B", {"T": rows})] == ["y", "w", "x", "z"]


def test_order_by_compares_times_and_numbers_not_text() -> None:
    rows = [{"N": 9, "T": "2026-12-01T09:00:00Z"}, {"N": 10, "T": "2026-12-01T10:00:00Z"}]
    assert [r["N"] for r in evaluate_kql("T | top 1 by N", {"T": rows})] == [10]
    assert [r["N"] for r in evaluate_kql("T | top 1 by T asc", {"T": rows})] == [9]


def test_distinct_and_project_variants() -> None:
    rows = [
        {"A": 1, "B": "x", "_tmp": 0},
        {"A": 1, "B": "x", "_tmp": 1},
        {"A": 2, "B": "y", "_tmp": 2},
    ]
    assert evaluate_kql("T | distinct A, B", {"T": rows}) == [
        {"A": 1, "B": "x"},
        {"A": 2, "B": "y"},
    ]
    assert len(evaluate_kql("T | distinct *", {"T": rows})) == 3
    query = "T | project-away _* | project-rename Count = A | project-reorder B"
    assert evaluate_kql(query, {"T": rows[:1]}) == [{"B": "x", "Count": 1}]
    assert list(evaluate_kql("T | project-keep B, A", {"T": rows[:1]})[0]) == ["A", "B"]


def test_serialize_row_number_prev_and_next() -> None:
    rows = [{"T": 3}, {"T": 1}, {"T": 2}]
    query = """
    T
    | order by T asc
    | serialize Row = row_number(), Gap = T - prev(T), Next = next(T, 1, -1)
    """
    assert evaluate_kql(query, {"T": rows}) == [
        {"T": 1, "Row": 1, "Gap": None, "Next": 2},
        {"T": 2, "Row": 2, "Gap": 1, "Next": 3},
        {"T": 3, "Row": 3, "Gap": 1, "Next": -1},
    ]


def test_mv_apply_with_typed_expansion_order_and_summarize() -> None:
    query = """
    T
    | mv-apply Start = Starts to typeof(datetime) on (
        order by Start asc
        | extend Gap = datetime_diff('second', Start, prev(Start))
        | where isnotnull(Gap)
        | summarize Intervals = count(), MeanGap = avg(Gap)
    )
    | project Host, Intervals, MeanGap
    """
    rows = [
        {
            "Host": "ws-01",
            "Starts": ["2026-12-01T00:02:00Z", "2026-12-01T00:00:00Z", "2026-12-01T00:01:00Z"],
        }
    ]
    expected = [{"Host": "ws-01", "Intervals": 2, "MeanGap": 60.0}]
    assert evaluate_kql(query, {"T": rows}) == expected


def test_mv_apply_builds_a_property_bag() -> None:
    query = """
    T
    | mv-apply P = Parameters on (
        summarize Settings = make_bag(bag_pack(tostring(P.Name), P.Value))
    )
    | project Forward = tostring(Settings.ForwardTo)
    """
    rows = [{"Parameters": [{"Name": "ForwardTo", "Value": "x@example.com"}, {"Name": "A"}]}]
    assert evaluate_kql(query, {"T": rows}) == [{"Forward": "x@example.com"}]


def test_mv_expand_null_gives_one_row_and_empty_array_none() -> None:
    rows = [{"Id": 1, "L": None}, {"Id": 2, "L": []}, {"Id": 3, "L": ["a", "b"]}]
    hits = evaluate_kql("T | mv-expand with_itemindex=I L to typeof(string)", {"T": rows})
    assert [(r["Id"], r["L"], r["I"]) for r in hits] == [(1, None, 0), (3, "a", 0), (3, "b", 1)]


def test_top_nested() -> None:
    rows = [
        {"Rule": "r1", "Src": "a", "Hits": 5},
        {"Rule": "r1", "Src": "b", "Hits": 1},
        {"Rule": "r1", "Src": "c", "Hits": 3},
        {"Rule": "r2", "Src": "a", "Hits": 2},
    ]
    query = "T | top-nested of Rule by Total = sum(Hits), top-nested 2 of Src by S = sum(Hits)"
    assert evaluate_kql(query, {"T": rows}) == [
        {"Rule": "r1", "Total": 9, "Src": "a", "S": 5},
        {"Rule": "r1", "Total": 9, "Src": "c", "S": 3},
        {"Rule": "r2", "Total": 2, "Src": "a", "S": 2},
    ]


def test_let_datatable_function_and_toscalar() -> None:
    query = """
    let Allowed = datatable(Name: string, Seen: datetime, Port: long) [
        "a.exe", datetime(2026-12-01), 443,
        'b.exe', datetime(null), 22
    ];
    let TurnedOn = (NewText: string, OldText: string, Setting: string) {
        NewText contains Setting and not(OldText contains Setting)
    };
    let Recent = (Since: timespan) { Logs | where TimeGenerated > ago(Since) };
    let Busiest = toscalar(Logs | summarize count() by Host | top 1 by count_ | project Host);
    Recent(1h)
    | where FileName !in (Allowed) and TurnedOn(New, Old, "on")
    | where Host == Busiest
    | project FileName
    """
    logs = [
        {"TimeGenerated": "2026-12-01T00:30:00Z", "Host": "h1", "FileName": "c.exe",
         "New": "x on", "Old": "x"},
        {"TimeGenerated": "2026-12-01T00:40:00Z", "Host": "h1", "FileName": "a.exe",
         "New": "x on", "Old": "x"},
        {"TimeGenerated": "2026-12-01T00:50:00Z", "Host": "h1", "FileName": "d.exe",
         "New": "x on", "Old": "x on"},
        {"TimeGenerated": "2026-11-30T00:00:00Z", "Host": "h2", "FileName": "e.exe",
         "New": "on", "Old": ""},
    ]
    hits = evaluate_kql(query, {"Logs": logs}, now="2026-12-01T01:00:00Z")
    assert hits == [{"FileName": "c.exe"}]


def test_datatable_values_have_their_declared_types() -> None:
    query = """
    let D = datatable(Seen: datetime, Port: long, On: bool, Tags: dynamic) [
        datetime(2026-12-01 10:00), 443, true, dynamic(["a"])
    ];
    D | extend Later = Seen + 1h
    """
    row = evaluate_kql(query, {})[0]
    assert row["Seen"] == datetime(2026, 12, 1, 10, tzinfo=UTC)
    assert row["Later"] == datetime(2026, 12, 1, 11, tzinfo=UTC)
    assert (row["Port"], row["On"], row["Tags"]) == (443, True, ["a"])


def test_in_operators_with_subqueries_and_let_tables() -> None:
    query = """
    let Bad = Indicators | where Active | project Ip;
    Conns
    | where SrcIp in (Bad) or DstIp in ((Indicators | where Active | project Ip))
    | where Host !in~ ("SKIP-ME") and Host has_any (HostTerms)
    | project Host
    """
    tables = {
        "Indicators": [
            {"Ip": "203.0.113.9", "Active": True},
            {"Ip": "203.0.113.8", "Active": False},
        ],
        "HostTerms": [{"Term": "web"}],
        "Conns": [
            {"SrcIp": "203.0.113.9", "DstIp": "10.0.0.1", "Host": "web-01"},
            {"SrcIp": "10.0.0.2", "DstIp": "203.0.113.9", "Host": "web-02"},
            {"SrcIp": "203.0.113.8", "DstIp": "10.0.0.1", "Host": "web-03"},
            {"SrcIp": "203.0.113.9", "DstIp": "10.0.0.1", "Host": "skip-me"},
            {"SrcIp": "203.0.113.9", "DstIp": "10.0.0.1", "Host": "db-01"},
        ],
    }
    query = query.replace("HostTerms)", "(HostTerms | project Term))")
    assert evaluate_kql(query, tables) == [{"Host": "web-01"}, {"Host": "web-02"}]


def test_has_all_and_has_any_use_whole_terms_with_lists() -> None:
    query = """
    let Terms = dynamic(["vssadmin", "delete"]);
    T | where Cmd has_all (Terms) and not(Cmd has_any ("quiet"))
    """
    rows = [{"Cmd": "vssadmin.exe Delete Shadows"}, {"Cmd": "vssadminx delete"},
            {"Cmd": "vssadmin delete /quiet"}]
    assert evaluate_kql(query, {"T": rows}) == [rows[0]]


def test_union_isfuzzy_skips_missing_tables_and_keeps_datatable_legs() -> None:
    query = """
    union isfuzzy=true withsource=Source
        (datatable(Id: string, Score: long) []),
        (Present | where Score > 1),
        (NotCollected | project Id)
    | project Source, Id
    """
    tables = {"Present": [{"Id": "a", "Score": 2}, {"Id": "b", "Score": 1}]}
    assert evaluate_kql(query, tables) == [{"Source": "union_arg1", "Id": "a"}]


def test_materialize_inside_an_expression() -> None:
    query = """
    let Seen = materialize(T | summarize by Id);
    T | where Id in (materialize(Seen | where Id != "b")) | count
    """
    rows = [{"Id": "a"}, {"Id": "b"}, {"Id": "a"}]
    assert evaluate_kql(query, {"T": rows}) == [{"Count": 2}]


def test_summarize_aggregations() -> None:
    query = """
    T
    | summarize Rows = count(), Total = sumif(N, Ok), Mean = avg(N), MeanOk = avgif(N, Ok),
        P50 = percentile(N, 50), Spread = stdev(N), Var = variance(N), Users = dcount(U, 2),
        Set = make_set(Tags, 3), Bag = make_bag(Extra),
        Ratio = round(toreal(countif(Ok)) / count(), 2),
        Joined = strcat_array(make_set(U), ","), arg_min(N, U), percentiles(N, 25, 75)
        by Group
    """
    rows = [
        {"Group": "g", "N": 1, "Ok": True, "U": "a", "Tags": ["x", "y"], "Extra": {"k": 1}},
        {"Group": "g", "N": 2, "Ok": False, "U": "b", "Tags": ["y", "z", "w"], "Extra": {"j": 2}},
        {"Group": "g", "N": 3, "Ok": True, "U": None, "Tags": None, "Extra": None},
        {"Group": "g", "N": None, "Ok": True, "U": "a", "Tags": [], "Extra": {"k": 3}},
    ]
    assert evaluate_kql(query, {"T": rows}) == [
        {
            "Group": "g",
            "Rows": 4,
            "Total": 4,
            "Mean": 2.0,
            "MeanOk": 2.0,
            "P50": 2,
            "Spread": 1.0,
            "Var": 1.0,
            "Users": 2,
            "Set": ["x", "y", "z"],
            "Bag": {"k": 1, "j": 2},
            "Ratio": 0.75,
            "Joined": "a,b",
            "N": 1,
            "U": "a",
            "percentile_N_25": 1,
            "percentile_N_75": 3,
        }
    ]


def test_summarize_arg_max_star_and_columns_and_empty_input() -> None:
    rows = [
        {"Id": "x", "T": "2026-12-01T01:00:00Z", "State": "old", "Extra": 1},
        {"Id": "x", "T": "2026-12-01T09:00:00Z", "State": "new", "Extra": 2},
        {"Id": "x", "T": "2026-12-01T10:00:00Z", "State": None, "Extra": None},
    ]
    rows[2]["T"] = None
    assert evaluate_kql("T | summarize arg_max(T, *) by Id", {"T": rows}) == [
        {"Id": "x", "T": "2026-12-01T09:00:00Z", "State": "new", "Extra": 2}
    ]
    assert evaluate_kql("T | summarize arg_min(T, State, Extra) by Id", {"T": rows}) == [
        {"Id": "x", "T": "2026-12-01T01:00:00Z", "State": "old", "Extra": 1}
    ]
    # Without `by`, summarize returns one row even for no input.
    empty = "T | where false | summarize Count = count(), S = make_set(Id)"
    assert evaluate_kql(empty, {"T": rows}) == [{"Count": 0, "S": []}]


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ('strcat_array(dynamic(["a", 1, "b"]), "-")', "a-1-b"),
        ('strcat_delim("-", "a", 1, "b")', "a-1-b"),
        ("array_concat(dynamic([1, 2]), dynamic([3]))", [1, 2, 3]),
        ("array_slice(dynamic([1, 2, 3, 4, 5]), 1, 3)", [2, 3, 4]),
        ("array_slice(dynamic([1, 2, 3, 4, 5]), -2, -1)", [4, 5]),
        ("set_difference(dynamic([1, 2, 3, 2]), dynamic([2]))", [1, 3]),
        ("set_union(dynamic([1, 2]), dynamic([2, 3]))", [1, 2, 3]),
        ("set_intersect(dynamic([1, 2, 3]), dynamic([3, 2, 5]))", [2, 3]),
        ("round(2.5)", 3.0),
        ("round(-2.5)", -3.0),
        ("round(2.98765, 3)", 2.988),
        ("todouble('1.5') + toreal(2)", 3.5),
        ("isnull(todouble('x'))", True),
        ("tobool('True')", True),
        ("isnull(tobool('maybe'))", True),
        ('substring("abcdef", 1, 3)', "bcd"),
        ('substring("abcdef", 2)', "cdef"),
        ('trim(@"[-\\s]+", " -abc- ")', "abc"),
        ('trim_start("x", "xxabc")', "abc"),
        ('replace_regex("a1b22", @"(\\d+)", @"<\\1>")', "a<1>b<22>"),
        ('extract_all(@"(\\d+)", "a1b22")', ["1", "22"]),
        ('extract_all(@"(\\w)=(\\d)", "a=1 b=2")', [["a", "1"], ["b", "2"]]),
        ('isnull(extract_all(@"(\\d)", "abc"))', True),
        ('parse_ipv4("10.0.0.1")', 167772161),
        ('parse_ipv4("10.1.2.3/8")', 167772160),
        ('isnull(parse_ipv4("10.0.0.300"))', True),
        ('parse_ipv6("127.0.0.1")', "0000:0000:0000:0000:0000:ffff:7f00:0001"),
        ('parse_ipv6("fe80::1")', "fe80:0000:0000:0000:0000:0000:0000:0001"),
        ('ipv4_is_in_range("10.1.2.3", "10.0.0.0/8")', True),
        ('ipv4_is_in_range("192.168.1.1", "10.0.0.0/8")', False),
        ('ipv4_is_in_any_range("192.168.1.5", "10.0.0.0/8", "192.168.0.0/16")', True),
        ('ipv4_is_in_any_range("8.8.8.8", dynamic(["10.0.0.0/8", "192.168.0.0/16"]))', False),
        ('ipv6_is_match("fe80::85d:e82c:9446:7994", "fe80::85d:e82c:9446:7995", 120)', True),
        ('ipv6_is_match("::ffff:7f00:1", "127.0.0.1")', True),
        ('parse_url("https://u:p@example.com:8443/a/b?x=1&y=2#f").Host', "example.com"),
        ('parse_url("https://example.com:8443/a?x=1")["Query Parameters"].x', "1"),
        ('url_decode("a%20b%2Fc")', "a b/c"),
        ("datetime_diff('year', datetime(2017-01-01), datetime(2000-12-31))", 17),
        ("datetime_diff('quarter', datetime(2017-07-01), datetime(2017-03-30))", 2),
        ("datetime_diff('month', datetime(2017-01-01), datetime(2015-12-30))", 13),
        ("datetime_diff('week', datetime(2017-10-29 00:00), datetime(2017-09-30 23:59))", 5),
        ("datetime_diff('day', datetime(2017-10-29 00:00), datetime(2017-09-30 23:59))", 29),
        ("datetime_diff('hour', datetime(2017-10-31 01:00), datetime(2017-10-30 23:59))", 2),
        (
            "datetime_diff('second', datetime(2017-10-30 23:00:10.100), "
            "datetime(2017-10-30 23:00:00.900))",
            10,
        ),
        (
            "datetime_diff('millisecond', datetime(2017-10-30 23:00:00.200100), "
            "datetime(2017-10-30 23:00:00.100900))",
            100,
        ),
        ("max_of(1, 5, 3)", 5),
        ("max_of(1, int(null))", 1),
        ("tostring(min_of(datetime(2026-01-01), datetime(2025-01-01)))", "2025-01-01T00:00:00Z"),
        ('bag_pack("a", 1, "b", "x")', {"a": 1, "b": "x"}),
        ('pack("a", 1)', {"a": 1}),
        ("abs(-3)", 3),
        ("floor(7.8)", 7),
        ("floor(17, 5)", 15),
        ("ceiling(7.2)", 8),
        ("tostring(startofday(datetime(2026-12-01 13:45)))", "2026-12-01T00:00:00Z"),
        (
            'format_datetime(datetime(2026-12-01 13:05:09), "yyyy-MM-dd HH:mm:ss")',
            "2026-12-01 13:05:09",
        ),
        ('tostring(dynamic({"a": [1, "b"], "c": true}))', '{"a":[1,"b"],"c":true}'),
        ('array_index_of(dynamic(["a", "b"]), "b")', 1),
        ('array_index_of(dynamic(["a", "b"]), "z")', -1),
        ("tostring(make_datetime(2026, 12, 1))", "2026-12-01T00:00:00Z"),
        ('countof("aaa", "aa")', 2),
        ('countof("a1b22", @"\\d", "regex")', 3),
        ('indexof("abcabc", "c")', 2),
        ('indexof("abcabc", "c", 3)', 5),
        ('indexof("abc", "z")', -1),
        ('reverse("abc")', "cba"),
        ('base64_decode_tostring("aGVsbG8=")', "hello"),
        ("isnan(1.0)", False),
        ('todatetime("2026-12-01T00:00:00Z") + 1d', datetime(2026, 12, 2, tzinfo=UTC)),
        ('tostring(totimespan("01:30:00"))', "01:30:00"),
        ("7 / 2", 3),
        ("7.0 / 2", 3.5),
        ("(datetime(2026-12-01 02:00) - datetime(2026-12-01 00:30)) / 1h", 1.5),
        ("5 between (1 .. 5)", True),
        ("-1h < 0h", True),
        ('@"C:\\Temp\\" == "C:\\\\Temp\\\\"', True),
        ('h"secret" =~ "SECRET"', True),
        ('"x" in~ ("X", "y")', True),
        ('"x" !in ("x")', False),
        ("isnull(int(null) < 5)", True),
        ("int(null) != 3", True),
        ("int(null) == 3", False),
        ("-14 % 12", 10),
        ("14 % -12", 2),
        ("-14 % -12", 10),
        ("9007199254740993 % 2", 1),
        ("toscalar(2)", 2),
        ("toscalar(print V = 3)", 3),
        ('toguid("invalid")', None),
        ('indexof("abc", "b", 0, 0)', -1),
        ("array_slice(dynamic([1, 2, 3, 4, 5]), 0, -7)", []),
        ("array_index_of(dynamic([1, 2, 1]), 1, 1)", 2),
        ("array_index_of(dynamic([1, 2, 1]), 1, 0, -1, 2)", 2),
        ('array_sort_asc(dynamic([2, 1]), dynamic(["b", "a"]))[1]', ["a", "b"]),
        ("array_sort_asc(dynamic([null, 2, 1]))", [1, 2, None]),
        ("array_sort_asc(dynamic([null, 2, 1]), false)", [None, 1, 2]),
        ("array_sort_desc(dynamic([1, 3, 2]))", [3, 2, 1]),
        ('string(null) == ""', True),
        ('hash_sha256("a")', "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"),
    ],
)
def test_scalar_functions(expr: str, expected: Any) -> None:
    assert _scalar(expr) == expected


def test_null_comparisons_follow_kusto() -> None:
    # https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
    rows = [{"N": None}, {"N": 3}]
    assert evaluate_kql("T | where N < 5", {"T": rows}) == [{"N": 3}]
    # A null differs from a non-null value.
    assert evaluate_kql("T | where N != 3", {"T": rows}) == [{"N": None}]
    assert evaluate_kql("T | where IsExcluded != true", {"T": [{"IsExcluded": None}]}) != []
    # Null stays null through between, not(), and and or, so where drops the row.
    assert evaluate_kql("T | where not(N between (1 .. 5))", {"T": rows}) == []
    assert evaluate_kql("T | where not(N < 1)", {"T": rows}) == [{"N": 3}]
    assert evaluate_kql("T | where not(N > 5 and true)", {"T": rows}) == [{"N": 3}]
    assert evaluate_kql("T | where N > 5 or true", {"T": rows}) == rows
    assert evaluate_kql("T | where not(N > 5 and false)", {"T": rows}) == rows


def test_toguid_evaluates_its_argument() -> None:
    rows = [{"Id": "6F8D1E9A-0000-4000-8000-000000000001"}]
    hits = evaluate_kql("T | extend G = toguid(Id), Bad = toguid(Name)", {"T": rows})
    assert hits[0]["G"] == "6f8d1e9a-0000-4000-8000-000000000001"
    assert hits[0]["Bad"] is None


def test_avg_of_timespans_and_datetimes() -> None:
    query = """
    datatable(T: timespan, D: datetime) [
        1h, datetime(2026-12-01 00:00),
        3h, datetime(2026-12-01 02:00)
    ]
    | summarize Mean = avg(T), MeanTime = avg(D), Late = avgif(T, T > 2h)
    """
    assert evaluate_kql(query, {}) == [
        {
            "Mean": timedelta(hours=2),
            "MeanTime": datetime(2026, 12, 1, 1, tzinfo=UTC),
            "Late": timedelta(hours=3),
        }
    ]


def test_arg_max_picks_a_row_when_every_value_is_null() -> None:
    rows = [{"Id": 1, "N": None, "Label": "keep"}]
    assert evaluate_kql("T | summarize arg_max(N, Label) by Id", {"T": rows}) == [
        {"Id": 1, "N": None, "Label": "keep"}
    ]
    assert evaluate_kql("T | summarize arg_min(N, *) by Id", {"T": rows}) == [
        {"Id": 1, "N": None, "Label": "keep"}
    ]


def test_mv_expand_kind_array_and_cast_only_types() -> None:
    rows = [{"X": {"a": 1}, "L": ["1", 2, True, None], "T": ["2026-12-01T00:00:00Z", 5]}]
    bag = evaluate_kql("T | mv-expand kind=array X | project K = X[0], V = X[1]", {"T": rows})
    assert bag == [{"K": "a", "V": 1}]
    longs = evaluate_kql("T | mv-expand L to typeof(long) | project L", {"T": rows})
    assert [r["L"] for r in longs] == [None, 2, None, None]
    strings = evaluate_kql("T | mv-expand L to typeof(string) | project L", {"T": rows})
    assert [r["L"] for r in strings] == ["1", None, None, None]
    times = evaluate_kql("T | mv-expand T to typeof(datetime) | project T", {"T": rows})
    assert [r["T"] for r in times] == [datetime(2026, 12, 1, tzinfo=UTC), None]


def test_print_evaluates_bare_operands() -> None:
    assert evaluate_kql("let X = 2; print X, R = X + 1", {}) == [{"X": 2, "R": 3}]


def test_range_runs_to_the_stop_bound_or_fails() -> None:
    assert evaluate_kql("range x from 1 to 5 step 2", {}) == [{"x": 1}, {"x": 3}, {"x": 5}]
    with pytest.raises(ValueError, match="range produces more than"):
        evaluate_kql("range x from 1 to 100001 step 1 | count", {})


def test_render_datatable_escapes_control_characters() -> None:
    kql = render_datatable_kql("T", [{"Uac": "\r\n\t%%2096"}], "T | take 1")
    assert '"\\r\\n\\t%%2096"' in kql
    rows = [{"Uac": "\r\n\t%%2096"}]
    assert evaluate_kql(kql.replace("T | take 1", "T | where Uac has '2096'"), {}) == rows


def test_run_harness_flags_missing_entity_mapping_and_custom_detail_columns(
    tmp_path: Path,
) -> None:
    rules_dir = tmp_path / "detections" / "rules"
    samples_dir = tmp_path / "tests" / "sample_data"
    rules_dir.mkdir(parents=True)
    samples_dir.mkdir(parents=True)

    rule = {
        "id": "11111111-2222-4333-8444-555555555555",
        "name": "Missing Output Column Test Rule",
        "targets": ["sentinel"],
        "trigger_threshold": 0,
        "entity_mappings": [
            {
                "entity_type": "Host",
                "field_mappings": [{"identifier": "HostName", "column_name": "MissingHost"}],
            }
        ],
        "custom_details": {"ExtraInfo": "MissingDetail"},
        "query": (
            'DeviceProcessEvents | where FileName =~ "cmd.exe" | project Timestamp, DeviceName'
        ),
    }
    sample = {
        "rule": "sample_missing_col",
        "table": "DeviceProcessEvents",
        "positive_cases": [
            {
                "name": "match",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "cmd.exe",
                    }
                ],
            }
        ],
        "negative_cases": [
            {
                "name": "benign",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "notepad.exe",
                    }
                ],
            }
        ],
    }
    (rules_dir / "sample_missing_col.yaml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    (samples_dir / "sample_missing_col.yaml").write_text(yaml.safe_dump(sample), encoding="utf-8")

    errors = run_harness(tmp_path)
    assert any("MissingHost" in err for err in errors)
    assert any("MissingDetail" in err for err in errors)


def test_run_harness_evaluates_rendered_sentinel_query(tmp_path: Path) -> None:
    rules_dir = tmp_path / "detections" / "rules"
    samples_dir = tmp_path / "tests" / "sample_data"
    rules_dir.mkdir(parents=True)
    samples_dir.mkdir(parents=True)

    rule = {
        "id": "11111111-2222-3333-4444-555555555556",
        "name": "Dual Target Timestamp Rule",
        "targets": ["sentinel", "defender_xdr"],
        "trigger_threshold": 0,
        "entity_mappings": [
            {
                "entity_type": "Host",
                "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}],
            }
        ],
        "query": (
            'DeviceProcessEvents | where Timestamp > ago(1h) and FileName =~ "cmd.exe" '
            "| project Timestamp, DeviceId, DeviceName, ReportId"
        ),
    }
    sample = {
        "rule": "sample_dual_target",
        "table": "DeviceProcessEvents",
        "now": "2026-12-01T00:30:00Z",
        "positive_cases": [
            {
                "name": "match",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:15:00Z",
                        "DeviceId": "dev-1",
                        "DeviceName": "ws-01",
                        "FileName": "cmd.exe",
                        "ReportId": 1,
                    }
                ],
            }
        ],
        "negative_cases": [
            {
                "name": "benign",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:15:00Z",
                        "DeviceId": "dev-1",
                        "DeviceName": "ws-01",
                        "FileName": "notepad.exe",
                        "ReportId": 2,
                    }
                ],
            }
        ],
    }
    (rules_dir / "sample_dual_target.yaml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    (samples_dir / "sample_dual_target.yaml").write_text(yaml.safe_dump(sample), encoding="utf-8")

    assert run_harness(tmp_path) == []


def test_run_harness_validates_hunting_queries_and_sample_hygiene(tmp_path: Path) -> None:
    rules_dir = tmp_path / "detections" / "rules"
    hunting_dir = tmp_path / "hunting" / "lotl"
    samples_dir = tmp_path / "tests" / "sample_data"
    hunting_samples = samples_dir / "hunting"
    rules_dir.mkdir(parents=True)
    hunting_dir.mkdir(parents=True)
    hunting_samples.mkdir(parents=True)

    rule = {
        "id": "11111111-2222-3333-4444-555555555557",
        "name": "Baseline Rule For Hunting Test",
        "targets": ["sentinel"],
        "trigger_threshold": 0,
        "query": (
            'DeviceProcessEvents | where FileName =~ "cmd.exe" | project Timestamp, DeviceName'
        ),
    }
    rule_sample = {
        "rule": "detections/rules/baseline_rule.yaml",
        "table": "DeviceProcessEvents",
        "positive_cases": [
            {
                "name": "match",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "cmd.exe",
                    }
                ],
            }
        ],
        "negative_cases": [
            {
                "name": "benign",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "notepad.exe",
                    }
                ],
            }
        ],
    }
    (rules_dir / "baseline_rule.yaml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    (samples_dir / "baseline_rule.yaml").write_text(yaml.safe_dump(rule_sample), encoding="utf-8")

    hunt = {
        "id": "11111111-2222-3333-4444-555555555558",
        "name": "Sample Remote SC Hunting Query",
        "query": (
            'DeviceProcessEvents | where FileName =~ "sc.exe" '
            '| where ProcessCommandLine has "binpath=" or ProcessCommandLine contains "\\\\\\\\" '
            "| project Timestamp, DeviceName, ProcessCommandLine"
        ),
    }
    hunt_sample = {
        "hunting": "hunting/lotl/sample_hunt.yaml",
        "table": "DeviceProcessEvents",
        "positive_cases": [
            {
                "name": "remote unc config",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "sc.exe",
                        "ProcessCommandLine": "sc.exe \\\\srv-02 config WinRM start= auto",
                    }
                ],
            }
        ],
        "negative_cases": [
            {
                "name": "local query",
                "rows": [
                    {
                        "Timestamp": "2026-12-01T00:00:00Z",
                        "DeviceName": "ws-01",
                        "FileName": "sc.exe",
                        "ProcessCommandLine": "sc.exe query WinRM",
                    }
                ],
            }
        ],
    }
    hunt_file = hunting_dir / "sample_hunt.yaml"
    hunt_sample_file = hunting_samples / "sample_hunt.yaml"
    hunt_file.write_text(yaml.safe_dump(hunt), encoding="utf-8")
    hunt_sample_file.write_text(yaml.safe_dump(hunt_sample), encoding="utf-8")

    assert run_harness(tmp_path) == []

    # Orphan hunting sample data file is flagged
    orphan = hunting_samples / "stale_hunt.yaml"
    orphan.write_text(yaml.safe_dump(hunt_sample), encoding="utf-8")
    orphan_errors = run_harness(tmp_path)
    assert any("orphan hunting sample data file" in err for err in orphan_errors)
    orphan.unlink()

    # Mismatched hunting path and failing negative case are flagged
    bad_sample = {
        **hunt_sample,
        "hunting": "hunting/lotl/wrong_name.yaml",
        "negative_cases": hunt_sample["positive_cases"],
    }
    hunt_sample_file.write_text(yaml.safe_dump(bad_sample), encoding="utf-8")
    bad_errors = run_harness(tmp_path)
    assert any("declares hunting 'hunting/lotl/wrong_name.yaml'" in err for err in bad_errors)
    assert any("expected 0 hits" in err for err in bad_errors)

    # Missing hunting sample data file is flagged
    hunt_sample_file.unlink()
    missing_errors = run_harness(tmp_path)
    assert any(
        "missing sample data file tests/sample_data/hunting/sample_hunt.yaml" in err
        for err in missing_errors
    )

    # Duplicate hunting slug across subdirectories is flagged
    other_dir = tmp_path / "hunting" / "other"
    other_dir.mkdir(parents=True)
    (other_dir / "sample_hunt.yaml").write_text(yaml.safe_dump(hunt), encoding="utf-8")
    dup_errors = run_harness(tmp_path)
    assert any("duplicate hunting query slug" in err for err in dup_errors)
