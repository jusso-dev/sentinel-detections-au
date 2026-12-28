# SOC Baseline Detections

The `soc_*` rules are a baseline that most security operations centres need, whatever the current threats are. They sit beside the rules that map to ASD and ACSC advisories. The [coverage report](coverage-report.md) lists every rule with its ATT&CK techniques.

> This is an independent community project. It is not produced, endorsed or supported by ASD, the ACSC or Microsoft.

## Packs

The file name prefix is the pack. Import only the packs whose data you collect, because a rule that reads a missing table cannot be created or will never fire.

| Pack | Platform | Data it needs | What it covers |
| --- | --- | --- | --- |
| `soc_identity_*` | Sentinel | Microsoft Entra ID sign-in, audit, service principal and risk logs, Microsoft Graph activity logs | Password spray, MFA fatigue, token theft, device code phishing, privileged roles, Conditional Access, federation, app permissions |
| `soc_ad_*` | Both | Windows security events from domain controllers, or Defender for Identity | Kerberoasting, DCSync, privileged groups, shadow credentials, log clearing, Group Policy |
| `soc_endpoint_*` | Both | Defender for Endpoint | Malicious documents, ClickFix, credential theft, tampering, lateral movement, remote access tools, ransomware, Linux and macOS |
| `soc_email_*` | Both | Defender for Office 365 | Delivered phishing, link clicks, impersonation, internal phishing, email bombing, Teams help desk scams |
| `soc_m365_*` | Both | Defender for Cloud Apps with the Microsoft 365 connector | Mail flow rules, delegation, audit and protection changes, mass download and deletion, sharing |
| `soc_azure_*` | Sentinel | Azure activity, Key Vault, Storage and AKS audit logs | Role assignment, logging and backup removal, run command, key access, disk export, cryptocurrency mining |
| `soc_network_*` | Sentinel | Firewall logs (CEF), Syslog, DNS, web application firewall, Azure Firewall, threat intelligence | Scans, large uploads, threat intelligence matches, DNS tunnelling, SSH brute force |
| `soc_health_*` | Sentinel | [Sentinel health and audit](https://learn.microsoft.com/en-us/azure/sentinel/health-audit), Usage, Heartbeat, query audit logs | Failing rules and connectors, silent log sources, lost agents, changed rules, log theft |

"Both" means the rule is rendered for Sentinel and Defender XDR, except for the `soc_ad_*` rules that read `SecurityEvent`, which are for Sentinel only. If your Sentinel workspace is connected to the Defender portal, import each rule on one platform only. Otherwise you get two alerts for each event.

## Settings these rules depend on

Some of this data is off by default or needs a licence. Without it the rule imports but never fires.

| Rules | What to check |
| --- | --- |
| `soc_ad_dcsync`, `soc_ad_shadow_credentials`, `soc_ad_group_policy_modified` | Directory service auditing is on, with audit entries on the domain root and the objects you want to watch. See [event 4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662). |
| All `soc_ad_*` rules on `SecurityEvent` | The data collection rule on domain controllers includes every event id the rules use |
| `soc_identity_leaked_credentials`, `soc_identity_token_theft_risk`, `soc_identity_high_risk_user`, `soc_identity_anonymous_ip_success` | [Risk details need Microsoft Entra ID P2](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks) |
| `soc_identity_graph_*`, `soc_identity_spn_new_country` | Entra ID diagnostic settings send Microsoft Graph activity and service principal sign-in logs to the workspace |
| `soc_azure_key_vault_bulk_read`, `soc_azure_storage_*`, `soc_azure_aks_*`, `soc_network_waf_*`, `soc_network_azure_firewall_*` | Diagnostic settings on each resource use resource-specific tables, not `AzureDiagnostics` |
| `soc_health_rule_failing`, `soc_health_connector_failing`, `soc_health_sentinel_rule_changed` | [Health and audit monitoring](https://learn.microsoft.com/en-us/azure/sentinel/health-audit) is on for the workspace. Only some connectors report health. |
| `soc_health_large_log_export` | Query auditing is on for the workspace |
| `soc_network_dns_tunnel`, `soc_network_ti_dns_domain` | DNS logs arrive in `ASimDnsActivityLogs` |
| `soc_network_ti_*` | A threat intelligence feed writes to `ThreatIntelIndicators` |

## Import in bulk

See [deploy/README.md](../deploy/README.md). Every method imports rules disabled.

## Before you enable rules

1. Start with rules marked `status: production`. They match specific, rare events.
2. Rules marked `status: experimental` use thresholds or match activity that can be legitimate. Run each query over the past week or two first. With Drover, `drover backtest` estimates alerts each day.
3. Set your own values in these rules:
   - `soc_identity_break_glass_signin`: your emergency access accounts.
   - `soc_identity_signin_outside_au_nz`: the countries your staff work from.
   - `soc_endpoint_remote_access_tool`: remove the tools you have approved.
   - `soc_m365_mail_items_accessed_app`: exclude approved applications.
4. Add exclusions for scanners, deployment pipelines and backup products.

Defender XDR sets the lookback from the frequency, so an [hourly rule reads the past four hours](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#lookback). Thresholds are therefore easier to reach there than in Sentinel, where the same rule reads one hour.

## What has been tested

Each rule has at least one sample that must match and one that must not, run in CI by a Python implementation of the KQL it uses. The queries were compiled with Drover against the table schemas on Microsoft Learn, and key event values were compared with Microsoft documentation and published Microsoft Sentinel rules. The rules have not been run against a live tenant.

## Not covered

- AWS, Google Cloud and third-party SaaS applications such as Okta, Salesforce and ServiceNow.
- Vendor-specific firewall events, such as administrator logons and configuration changes.
- Your own business applications, and data loss rules that depend on your sensitivity labels.
