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

Each rule has one sample that must match and one that must not, run in CI by a Python implementation of the KQL it uses. The rules have not been run against a live tenant.

## Not covered

- AWS, Google Cloud and third-party SaaS applications such as Okta, Salesforce and ServiceNow.
- Vendor-specific firewall events, such as administrator logons and configuration changes.
- Your own business applications, and data loss rules that depend on your sensitivity labels.
