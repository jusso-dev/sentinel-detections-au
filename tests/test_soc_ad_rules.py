"""Regression tests for hardened Active Directory detection rules."""

from __future__ import annotations

from pathlib import Path

import yaml

from pipeline.kql_harness import evaluate_kql

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_rule(stem: str) -> dict:
    return yaml.safe_load(
        (REPO_ROOT / "detections" / "rules" / f"{stem}.yaml").read_text(encoding="utf-8")
    )


def test_adcs_san_avoids_city_false_positive_and_parses_eventdata() -> None:
    rule = _load_rule("soc_ad_adcs_san_or_template_change")
    rows = [
        {
            "TimeGenerated": "2026-12-01T03:10:00Z",
            "EventID": 4887,
            "Computer": "CA01.contoso.example",
            "SubjectUserName": "WS042$",
            "EventData": (
                '<EventData><Data Name="Requester">CONTOSO\\WS042$</Data>'
                '<Data Name="Attributes">CertificateTemplate:WebServer\n'
                "Subject:CN=web01,L=San Jose</Data></EventData>"
            ),
        },
        {
            "TimeGenerated": "2026-12-01T03:12:00Z",
            "EventID": 4886,
            "Computer": "CA01.contoso.example",
            "SubjectUserName": "jcitizen",
            "EventData": (
                '<EventData><Data Name="Requester">CONTOSO\\jcitizen</Data>'
                '<Data Name="Attributes">CertificateTemplate:SubCA\n'
                "san:upn=administrator@contoso.example</Data></EventData>"
            ),
        },
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["AccountName"] == "jcitizen"
    assert hits[0]["AccountDomain"] == "CONTOSO"


def test_password_spray_correlates_ipv4_mapped_ipv6_success_and_4625_workstation() -> None:
    rule = _load_rule("soc_ad_password_spray")
    failures = [
        {
            "TimeGenerated": "2026-12-01T03:10:00Z",
            "EventID": 4771,
            "Computer": "DC01.contoso.example",
            "TargetUserName": f"user{i}",
            "EventData": (
                f'<EventData><Data Name="TargetUserName">user{i}</Data>'
                '<Data Name="Status">0x18</Data>'
                '<Data Name="IpAddress">::ffff:192.0.2.44</Data></EventData>'
            ),
        }
        for i in range(1, 22)
    ]
    success = {
        "TimeGenerated": "2026-12-01T03:18:00Z",
        "EventID": 4624,
        "Computer": "DC01.contoso.example",
        "TargetUserName": "user9",
        "IpAddress": "::FFFF:192.0.2.44",
    }
    hits = evaluate_kql(
        rule["query"], {"SecurityEvent": failures + [success]}, now="2026-12-01T03:30:00Z"
    )
    assert len(hits) == 1
    assert hits[0]["SourceIP"] == "192.0.2.44"
    assert hits[0]["Succeeded"] is True
    assert "user9" in hits[0]["SucceededAccounts"]


def test_sid_history_event_4765_populates_source_sid_and_privileged_flag() -> None:
    rule = _load_rule("soc_ad_sid_history_added")
    rows = [
        {
            "TimeGenerated": "2026-12-01T03:12:00Z",
            "EventID": 4765,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "jcitizen",
            "SubjectDomainName": "CONTOSO",
            "TargetUserName": "svc-report",
            "EventData": (
                '<EventData><Data Name="SourceSid">S-1-5-21-1-1-1-519</Data>'
                '<Data Name="TargetUserName">svc-report</Data></EventData>'
            ),
        }
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["SidHistory"] == "S-1-5-21-1-1-1-519"
    assert hits[0]["PrivilegedSid"] is True


def test_dcsync_rpc_normalises_ipv4_mapped_ipv6_and_hex_opnum() -> None:
    rule = _load_rule("soc_ad_dcsync_rpc_call")
    rows = [
        {
            "TimeGenerated": "2026-12-05T03:10:00Z",
            "EventID": 5712,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "DC02$",
            "SubjectDomainName": "CONTOSO",
            "InterfaceUuid": "{e3514235-4b06-11d1-ab04-00c04fc2dcd2}",
            "RemoteIpAddress": "192.0.2.11",
            "EventData": '<EventData><Data Name="OpNum">3</Data></EventData>',
        },
        {
            "TimeGenerated": "2026-12-15T03:10:00Z",
            "EventID": 5712,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "dc02$",
            "SubjectDomainName": "contoso",
            "InterfaceUuid": "{e3514235-4b06-11d1-ab04-00c04fc2dcd2}",
            "RemoteIpAddress": "::ffff:192.0.2.11",
            "EventData": '<EventData><Data Name="OpNum">0x3</Data></EventData>',
        },
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-15T03:30:00Z")
    assert hits == []


def test_kerberoasting_merges_mixed_case_requester_and_service_names() -> None:
    rule = _load_rule("soc_ad_kerberoasting")
    rows = [
        {
            "TimeGenerated": "2026-12-01T03:01:00Z",
            "EventID": 4769,
            "Computer": "DC01.contoso.example",
            "EventData": (
                '<EventData><Data Name="TargetUserName">jcitizen@CONTOSO.EXAMPLE</Data>'
                '<Data Name="ServiceName">svc-app1</Data>'
                '<Data Name="TicketEncryptionType">0x17</Data>'
                '<Data Name="IpAddress">::ffff:192.0.2.44</Data>'
                '<Data Name="Status">0x0</Data></EventData>'
            ),
        },
        {
            "TimeGenerated": "2026-12-01T03:02:00Z",
            "EventID": 4769,
            "Computer": "DC01.contoso.example",
            "EventData": (
                '<EventData><Data Name="TargetUserName">JCITIZEN@contoso.example</Data>'
                '<Data Name="ServiceName">svc-app2</Data>'
                '<Data Name="TicketEncryptionType">0x17</Data>'
                '<Data Name="IpAddress">192.0.2.44</Data>'
                '<Data Name="Status">0x0</Data></EventData>'
            ),
        },
        {
            "TimeGenerated": "2026-12-01T03:03:00Z",
            "EventID": 4769,
            "Computer": "DC01.contoso.example",
            "EventData": (
                '<EventData><Data Name="TargetUserName">jCitizen@Contoso.Example</Data>'
                '<Data Name="ServiceName">svc-app3</Data>'
                '<Data Name="TicketEncryptionType">0x17</Data>'
                '<Data Name="IpAddress">::FFFF:192.0.2.44</Data>'
                '<Data Name="Status">0x0</Data></EventData>'
            ),
        },
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["Rc4Services"] == 3
    assert hits[0]["SourceIP"] == "192.0.2.44"


def test_shadow_credentials_catches_user_self_write_but_allows_computer_self_registration() -> None:
    rule = _load_rule("soc_ad_shadow_credentials")
    rows = [
        {
            "TimeGenerated": "2026-12-01T03:10:00Z",
            "EventID": 5136,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "jcitizen",
            "SubjectDomainName": "CONTOSO",
            "EventData": (
                '<EventData><Data Name="ObjectDN">CN=jcitizen,OU=Users,DC=contoso,DC=example</Data>'
                '<Data Name="ObjectClass">user</Data>'
                '<Data Name="AttributeLDAPDisplayName">msDS-KeyCredentialLink</Data>'
                '<Data Name="OperationType">%%14674</Data></EventData>'
            ),
        },
        {
            "TimeGenerated": "2026-12-01T03:11:00Z",
            "EventID": 5136,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "WS042$",
            "SubjectDomainName": "CONTOSO",
            "EventData": (
                "<EventData>"
                '<Data Name="ObjectDN">CN=WS042,OU=Workstations,DC=contoso,DC=example</Data>'
                '<Data Name="ObjectClass">computer</Data>'
                '<Data Name="AttributeLDAPDisplayName">msDS-KeyCredentialLink</Data>'
                '<Data Name="OperationType">%%14674</Data></EventData>'
            ),
        },
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["SubjectUserName"] == "jcitizen"


def test_adminsdholder_flags_get_changes_and_ignores_unrelated_attribute() -> None:
    rule = _load_rule("soc_ad_adminsdholder_acl_change")
    rows = [
        {
            "TimeGenerated": "2026-12-01T03:10:00Z",
            "EventID": 5136,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "jcitizen",
            "SubjectDomainName": "CONTOSO",
            "SubjectLogonId": "0x3e7a12",
            "EventData": (
                '<EventData><Data Name="ObjectDN">DC=contoso,DC=example</Data>'
                '<Data Name="ObjectClass">domainDNS</Data>'
                '<Data Name="AttributeLDAPDisplayName">description</Data>'
                '<Data Name="AttributeValue">Reviewed nTSecurityDescriptor</Data>'
                '<Data Name="OperationType">%%14674</Data></EventData>'
            ),
        },
        {
            "TimeGenerated": "2026-12-01T03:12:00Z",
            "EventID": 5136,
            "Computer": "DC01.contoso.example",
            "SubjectUserName": "jcitizen",
            "SubjectDomainName": "CONTOSO",
            "SubjectLogonId": "0x3e7a12",
            "EventData": (
                '<EventData><Data Name="ObjectDN">DC=contoso,DC=example</Data>'
                '<Data Name="ObjectClass">domainDNS</Data>'
                '<Data Name="AttributeLDAPDisplayName">nTSecurityDescriptor</Data>'
                '<Data Name="AttributeValue">'
                "O:DAG:DAD:(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-1-1-1105)"
                "</Data>"
                '<Data Name="OperationType">%%14674</Data></EventData>'
            ),
        },
    ]
    hits = evaluate_kql(rule["query"], {"SecurityEvent": rows}, now="2026-12-01T03:30:00Z")
    assert len(hits) == 1
    assert hits[0]["GrantsReplication"] is True
