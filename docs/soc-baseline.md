# SOC Baseline Detections

The `soc_*` rules are a baseline that most security operations centres need to protect cloud native environments, whatever the current threats are. They sit beside the rules that map to ASD and ACSC advisories. The [coverage report](coverage-report.md) lists every rule with its ATT&CK techniques.

> This is an independent community project. It is not produced, endorsed or supported by ASD, the ACSC or Microsoft.

## Packs

The file name prefix is the pack. Packs marked as coming have no rules yet. Import only the packs whose data you collect, because a rule that reads a missing table cannot be created or will never fire.

| Pack | Platform | Data it needs | What it covers |
| --- | --- | --- | --- |
| `soc_identity_*` | Sentinel | Microsoft Entra ID sign-in, audit, service principal and risk logs, Microsoft Graph activity logs | Password spray, MFA fatigue, token theft, device code phishing, privileged roles, Conditional Access, federation, app permissions |
| `soc_endpoint_*` | Both | Defender for Endpoint | Malicious documents, ClickFix, credential theft, Defender tampering and exclusions, ASR and Exploit Guard triggers, lateral movement, remote access tools, ransomware, Linux and macOS |
| `soc_email_*` | Both | Defender for Office 365, Defender for Cloud Apps | Delivered phishing, link clicks, impersonation, internal phishing, email bombing, quarantine releases, Teams help desk scams |
| `soc_m365_*` | Both | Defender for Cloud Apps with the Microsoft 365 connector | Mail flow rules, delegation, audit, protection and Tenant Allow List changes, mass download and deletion, sharing |
| `soc_azure_*` | Sentinel | Azure activity, Defender for Cloud alerts, Key Vault, Storage and AKS audit logs | Role assignment, logging, DDoS and backup removal, WAF and Front Door changes, SQL and App Service secrets, Defender for Cloud alerts and JIT access, run command, key access and deletion, storage public access and mass deletion, disk export, cryptocurrency mining |
| `soc_network_*` | Sentinel | Azure Firewall, Azure Front Door, Application Gateway WAF, Azure DDoS Protection, DNS, Syslog from Linux virtual machines, Defender for Endpoint, threat intelligence | Azure Firewall threat matches, Front Door and Application Gateway WAF attacks and unblocked exploits, web reconnaissance, DDoS mitigation, threat intelligence matches, DNS tunnelling, SSH brute force |
| `soc_ad_*` (coming in [#49](https://github.com/jusso-dev/sentinel-detections-au/issues/49)) | Sentinel | Windows Security events from Active Directory domain controllers, and from AD CS and AD FS servers, in [`SecurityEvent`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent) | DCSync, Kerberoasting and AS-REP roasting, shadow credentials, AD CS certificate abuse, privileged group and AdminSDHolder changes, delegation and SID history, Group Policy changes, AD FS signing key theft, NTDS.dit theft, password spray, cleared logs |
| `soc_devops_*` | Sentinel | [Azure DevOps audit events](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming) in `AzureDevOpsAuditing` | Audit stream and security policy changes, branch protection and deployment approval removal, administrator groups, service connections, build agents, extensions, personal access tokens, pipeline changes, mass deletion |
| `soc_ad_*` | Sentinel | Windows Security events from Active Directory domain controllers, and from AD CS and AD FS servers, in [`SecurityEvent`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent) | DCSync, Kerberoasting and AS-REP roasting, shadow credentials, AD CS certificate abuse, privileged group and AdminSDHolder changes, delegation and SID history, Group Policy changes, AD FS signing key theft, NTDS.dit theft, password spray, cleared logs |
| `soc_devops_*` (coming in [#55](https://github.com/jusso-dev/sentinel-detections-au/issues/55)) | Sentinel | [Azure DevOps audit events](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming) in `AzureDevOpsAuditing` | Audit stream and security policy changes, branch protection and deployment approval removal, administrator groups, service connections, build agents, extensions, personal access tokens, pipeline changes, mass deletion |
| `soc_health_*` | Sentinel | [Sentinel health and audit](https://learn.microsoft.com/en-us/azure/sentinel/health-audit), Usage, Heartbeat, query audit logs | Failing rules and connectors, silent log sources, lost agents, changed rules, log theft |

"Both" means the rule is rendered for Sentinel and Defender XDR. If your Sentinel workspace is connected to the Defender portal, import each rule on one platform only. Otherwise you get two alerts for each event.

## Settings these rules depend on

Some of this data is off by default or needs a licence. Without it the rule imports but never fires.

| Rules | What to check |
| --- | --- |
| `soc_identity_leaked_credentials`, `soc_identity_token_theft_risk`, `soc_identity_high_risk_user`, `soc_identity_anonymous_ip_success` | [Risk details need Microsoft Entra ID P2](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks) |
| `soc_identity_risky_user_still_signing_in`, `soc_identity_risk_dismissed` | [Microsoft Entra ID Protection](https://learn.microsoft.com/en-us/entra/id-protection/howto-export-risk-data) risky user and risk detection logs (`AADRiskyUsers`, `AADUserRiskEvents`) are sent to the workspace. They need Microsoft Entra ID P2. |
| `soc_identity_device_code_*`, `soc_identity_session_multiple_networks`, `soc_identity_legacy_auth_success`, `soc_identity_low_slow_password_spray` and other rules that read non-interactive sign-ins | Entra ID diagnostic settings send [non-interactive user sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins) (`AADNonInteractiveUserSignInLogs`) to the workspace |
| `soc_identity_graph_*`, `soc_identity_spn_new_country` | Entra ID diagnostic settings send Microsoft Graph activity and service principal sign-in logs to the workspace |
| `soc_email_send_burst_baseline`, `soc_email_teams_guest_first_contact`, `soc_m365_download_spike_baseline`, `soc_m365_new_app_reading_mail` | The [Microsoft 365 connector](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors/office-365) sends Exchange, SharePoint and Teams activity to `OfficeActivity` |
| `soc_m365_intune_*` | [Intune diagnostic settings](https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/review-logs-using-azure-monitor) send `AuditLogs` to the workspace (the `IntuneAuditLogs` table) |
| `soc_m365_oauth_app_read_spike`, `soc_m365_new_app_reading_mail` | Entra ID diagnostic settings send Microsoft Graph activity logs and service principal sign-in logs; `CloudAppEvents` comes from the Defender XDR connector. Either source alone is enough, and neither needs the Sentinel data lake. |
| `soc_azure_key_vault_bulk_read`, `soc_azure_key_vault_secret_deleted`, `soc_azure_storage_anonymous_read`, `soc_azure_storage_mass_deletion`, `soc_azure_aks_*`, `soc_network_waf_*`, `soc_network_azure_firewall_*` | Diagnostic settings on each resource use resource-specific tables, not `AzureDiagnostics` |
| `soc_azure_storage_keys_listed`, `soc_azure_storage_public_access_enabled`, `soc_azure_waf_or_frontdoor_changed`, `soc_azure_ddos_protection_removed`, `soc_azure_app_service_credentials_accessed`, `soc_azure_sql_firewall_or_audit_changed`, `soc_azure_defender_jit_or_automation_changed` | Azure Activity connector streams subscription activity logs into `AzureActivity` |
| `soc_network_firewall_*` | Azure Firewall [resource-specific logs](https://learn.microsoft.com/en-us/azure/firewall/firewall-structured-logs) (`AZFW*` tables). Some rules need optional features: [Top flows and flow trace](https://learn.microsoft.com/en-us/azure/firewall/enable-top-ten-and-flow-trace) (`AZFWFatFlow`, `AZFWFlowTrace`), the [DNS proxy](https://learn.microsoft.com/en-us/azure/firewall/dns-settings) (`AZFWDnsQuery`), and Azure Firewall Premium for IDPS. Firewall metrics must go to `AzureMetrics` for the health rule. |
| `soc_network_waf_*`, `soc_network_appgw_*` | Application Gateway access, firewall and performance logs in resource-specific tables, or in `AzureDiagnostics` for older diagnostic settings. Both are read. |
| `soc_network_frontdoor_*`, `soc_network_ddos_attack_detected` | [Azure Front Door](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/how-to-logs) and [Azure DDoS Protection](https://learn.microsoft.com/en-us/azure/ddos-protection/diagnostic-logging) diagnostic settings send resource logs to `AzureDiagnostics` |
| `soc_azure_app_service_kudu_or_webshell` | App Service [diagnostic settings](https://learn.microsoft.com/en-us/azure/app-service/troubleshoot-diagnostic-logs#send-logs-to-azure-monitor) send `AppServiceHTTPLogs` to the workspace |
| `soc_azure_vm_imds_token_theft` | Linux virtual machines send process events to `Syslog`, or Windows ones send event 4688 with [command line auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) to `SecurityEvent` |
| `soc_azure_defender_for_cloud_high_alert` | [Microsoft Defender for Cloud data connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-defender-for-cloud) streams alerts into `SecurityAlert` |
| `soc_health_rule_failing`, `soc_health_connector_failing`, `soc_health_sentinel_rule_changed` | [Health and audit monitoring](https://learn.microsoft.com/en-us/azure/sentinel/health-audit) is on for the workspace. Only some connectors report health; `soc_health_log_source_silent` covers the rest. For the data collection rule part of `soc_health_connector_failing`, turn on [error logs for each data collection rule](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-monitor) (`DCRLogErrors`). |
| `soc_health_large_log_export` | Query auditing is on for the workspace |
| `soc_network_flow_*` | [Virtual network flow logs with traffic analytics](https://learn.microsoft.com/en-us/azure/network-watcher/traffic-analytics) send `NTANetAnalytics` and `NTAIpDetails` to the workspace. Traffic analytics processes flow logs every 10 or 60 minutes, so choose 10 minutes for faster alerts. |
| `soc_network_perimeter_*` | Azure Firewall [resource-specific logs](https://learn.microsoft.com/en-us/azure/firewall/firewall-structured-logs) (`AZFW*` tables), [Azure Bastion audit logs](https://learn.microsoft.com/en-us/azure/bastion/diagnostic-logs) and the Azure Activity connector, depending on the rule |
| `soc_network_dns_tunnel`, `soc_network_ti_dns_domain` | DNS logs arrive in `ASimDnsActivityLogs` |
| `soc_network_ti_*`, `soc_network_frontdoor_ti_ip`, `soc_network_waf_ti_ip` | A threat intelligence feed writes to `ThreatIntelIndicators` |
| Every rule with a `ThreatIntelMatch` custom detail | Optional. With a [threat intelligence feed](https://learn.microsoft.com/en-us/azure/sentinel/understand-threat-intelligence) writing to `ThreatIntelIndicators`, the detail lists matching indicator ids for the address, domain, URL or hash the alert returns. Without one the rule still fires and the detail is empty. These rules look back 14 days so the indicators are in range, but each still filters its own events to its original window. |
| `soc_endpoint_esxi_ransomware_commands` | VMware ESXi hosts send syslog to a Linux collector running the [Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/sentinel/connect-cef-syslog-ama), so events arrive in `Syslog` |
| `soc_ad_*` | Domain controllers send Security events to the workspace, with the [audit policy Microsoft recommends for domain controllers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), including Directory Service Access, Directory Service Changes and the Kerberos subcategories |
| `soc_devops_*` | [Auditing is turned on](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/azure-devops-auditing) for the Azure DevOps organisation, which must be backed by Microsoft Entra ID, and an [audit stream](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming) sends events to the workspace. Auditing is off by default. |

## Import in bulk

See [deploy/README.md](../deploy/README.md). Every method imports rules disabled.

## Before you enable rules

1. Start with rules marked `status: production`. They match specific, rare events.
2. Rules marked `status: experimental` use thresholds or match activity that can be legitimate. Run each query over the past week or two first. With Drover, `drover backtest` estimates alerts each day.
3. Set your own values in these rules:
   - `soc_identity_break_glass_signin`: your emergency access accounts.
   - `soc_identity_signin_outside_au_nz`: the countries your staff work from.
   - `soc_identity_device_code_new_network_or_replay`: `AllowedAccounts` (meeting room, kiosk and IoT accounts that use device code) and `TrustedAsns` (your own networks, as strings). `soc_identity_mfa_or_device_registered_new_network` uses the same `TrustedAsns`.
   - `soc_identity_syncjacking_source_anchor`: `SyncIdentities`, any Entra Connect or Cloud Sync identity not recognised by name.
   - `soc_identity_new_external_tenant_signin`: `AllowedTenants`, partner tenants your staff sign in to.
   - `soc_identity_admin_portal_no_ca`, `soc_identity_signin_no_ca_applied`, `soc_identity_guest_granted_privilege`, `soc_identity_privileged_no_phish_resistant_mfa`: their exclusion lists.
   - `soc_endpoint_remote_access_tool`: remove the tools you have approved.
   - `soc_ad_*`: `ApprovedAccounts` (Entra Connect and other accounts allowed to replicate), `ApprovedSources` (vulnerability scanners and service hosts) and `ApprovedProvisioners` (Windows Hello for Business and Intune provisioning accounts).
   - `soc_endpoint_*` and `lotl_vssadmin_shadow_delete`: `ApprovedParents`, `ApprovedDevices` and `ApprovedProcesses` for your backup, deployment and profile tools.
   - `soc_m365_mail_items_accessed_app`: exclude approved applications.
   - `soc_network_appgw_origin_bypass`: replace the placeholder backend range with the current [AzureFrontDoor.Backend service tag](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview) ranges and list the hosts that should only be reached through Front Door. It does nothing until you do.
   - `soc_network_firewall_outbound_admin_protocol`: `ApprovedDestinations`; `soc_network_firewall_dns_proxy_risky_service`: the watched services.
   - `soc_network_flow_*` and `soc_network_perimeter_*`: `ApprovedScanners` (your vulnerability scanners), and check the port and category lists (`MgmtPorts`, `LateralPorts`, `SuspectPorts`, `MiningPorts`, `RiskyCategories`, `TunnelDomains`) against what your network allows.
   - `soc_azure_*` and `soc_health_sentinel_rule_changed`: `ApprovedCallers`, the pipeline, Sentinel Repositories and Azure Policy remediation identities that change these settings on purpose. `soc_azure_lighthouse_delegation` uses `ApprovedTenants` (your managed service providers), `soc_azure_storage_external_copy` uses `OwnAccounts`, and `soc_azure_storage_anonymous_read` uses `PublicContainers`.
   - `soc_azure_aks_privileged_pod`: `AllowedNamespaces`; `soc_azure_aks_secret_enumeration`: `AllowedIdentities`; `soc_azure_app_service_kudu_or_webshell`: `CicdRanges`, your deployment pipeline addresses.
   - `soc_m365_oauth_app_read_spike`: `ExcludedApps`, approved backup, archiving and eDiscovery apps.
   - `soc_email_teams_external_then_remote_tool`: `ApprovedSenderDomains`, your real external support providers.
   - `soc_email_bombing`: `SharedMailboxes` that normally receive mail from many senders.
   - `soc_email_phish_url_click`: `SimulationDomains` used by your phishing simulation provider.
4. Add exclusions for scanners, deployment pipelines and backup products.

Defender XDR sets the lookback from the frequency, so an [hourly rule reads the past four hours](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#lookback). Thresholds are therefore easier to reach there than in Sentinel, where the same rule reads one hour.

## What has been tested

Each rule has at least one sample that must match and one that must not, run in CI by a Python implementation of the KQL it uses. The queries were compiled with Drover against the table schemas on Microsoft Learn, and key event values were compared with Microsoft documentation and published Microsoft Sentinel rules. The rules have not been run against a live tenant.

## Not covered

- AWS, Google Cloud and third-party SaaS applications such as Okta, Salesforce and ServiceNow.
- On-premises systems other than the domain controller, AD CS and AD FS events in `soc_ad_*`: Defender for Identity, and firewall or VPN appliances that send CEF logs. If you run a hybrid environment, monitor these separately.
- Your own business applications, and data loss rules that depend on your sensitivity labels.
