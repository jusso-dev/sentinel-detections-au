# ISM Mapping and Detection Coverage Report

This report is generated automatically from repository advisories, detection rules and
hunting queries via `python -m pipeline.coverage`.

> This is an independent community project. It is not produced, endorsed or supported by
> ASD, the ACSC or Microsoft. Always consult the current official
> [ASD Information Security Manual (ISM)](https://www.cyber.gov.au/ism) and
> [ASD ACSC Alerts and Advisories](https://www.cyber.gov.au/alerts-and-advisories).

## Summary

| Metric | Count |
| --- | ---: |
| ASD/ACSC advisories tracked | 10 |
| Advisories mapped to detections | 9 |
| Canonical detection rules (Sentinel and/or Defender XDR) | 337 |
| Threat hunting queries | 15 |
| Unique MITRE ATT&CK Enterprise techniques covered | 188 |
| Unique ASD ISM controls referenced | 10 |

## MITRE ATT&CK Navigator layer

An Enterprise ATT&CK Navigator layer (matrix version `20.1`) is maintained at [mappings/attack-navigator-layer.json](../mappings/attack-navigator-layer.json).
Import that JSON file into the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
to visualise technique coverage and inspect linked ISM controls per technique.

## ASD ISM control coverage

| ISM Control | ISM Guideline Area | Topic (summary) | Rules / Queries |
| --- | --- | --- | ---: |
| `ISM-0580` | Guidelines for Security Assurance | Security monitoring policy | 352 |
| `ISM-0843` | Guidelines for System Hardening | Application control on workstations | 62 |
| `ISM-1228` | Guidelines for Security Assurance | Timely analysis of cyber security events to identify incidents | 169 |
| `ISM-1405` | Guidelines for Security Assurance | Centralised event logging facility | 352 |
| `ISM-1504` | Guidelines for System Access | Multi-factor authentication to online services that handle sensitive data | 48 |
| `ISM-1511` | Guidelines for System Management | Backups performed and retained to meet business continuity needs | 11 |
| `ISM-1623` | Guidelines for System Hardening | Central logging of PowerShell module, script block and transcription events | 10 |
| `ISM-1650` | Guidelines for System Access | Central logging of privileged account and security group management events | 61 |
| `ISM-1683` | Guidelines for System Access | Central logging of multi-factor authentication events | 5 |
| `ISM-2185` | Guidelines for System Management | Rapid mitigation and remediation of exploited vulnerabilities in exposed assets | 22 |

### Detections and hunting queries by ISM control

#### `ISM-0580`: Security monitoring policy

- **Detection:** [AI Agent Added a Credential to an Application](../detections/rules/agentid_agent_changes_credentials.yaml) (`T1098.001`)
- **Detection:** [AI Agent Repeatedly Blocked by Conditional Access](../detections/rules/agentid_blocked_by_conditional_access.yaml) (`T1078.004`)
- **Detection:** [Credential Added to an Agent Identity Blueprint](../detections/rules/agentid_blueprint_credential_added.yaml) (`T1098.001`)
- **Detection:** [Agent Identity Blueprint Signed In With a Client Secret](../detections/rules/agentid_blueprint_secret_signin.yaml) (`T1078.004`)
- **Detection:** [Permission to Control AI Agent Identities Granted](../detections/rules/agentid_control_permission_granted.yaml) (`T1098.003`)
- **Detection:** [AI Agent Signed In From a New Network](../detections/rules/agentid_new_network_signin.yaml) (`T1078.004`)
- **Detection:** [Tenant-Wide Consent to Let an AI Agent Act for Users](../detections/rules/agentid_tenant_wide_agent_consent.yaml) (`T1528`)
- **Detection:** [ClickFix OpenCode Campaign Unattended OpenCode Agent or Campaign Network Activity](../detections/rules/ai_attack_clickfix_opencode_agent_and_network.yaml) (`T1059.001, T1071.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Fake PDF Viewer Extension and Staging Files](../detections/rules/ai_attack_clickfix_opencode_extension_sideload.yaml) (`T1176.001, T1539, T1005`)
- **Detection:** [ClickFix OpenCode Campaign Installer Run From a Pasted Command](../detections/rules/ai_attack_clickfix_opencode_lure.yaml) (`T1204.004, T1059.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Hidden Scheduled Task Persistence](../detections/rules/ai_attack_clickfix_opencode_task_persistence.yaml) (`T1053.005, T1059.001`)
- **Detection:** [AI Coding Agent Starting Offensive Security Tools](../detections/rules/ai_attack_coding_agent_offensive_tools.yaml) (`T1059, T1046, T1087`)
- **Detection:** [Offensive AI Pentest Stack Started in a Container](../detections/rules/ai_attack_framework_container_runner.yaml) (`T1610`)
- **Detection:** [Autonomous AI Pentest Framework Files or Working Directories Written](../detections/rules/ai_attack_framework_file_artifacts.yaml) (`T1059, T1543.001, T1543.002, T1005`)
- **Detection:** [Autonomous AI Pentest Framework Run on an Endpoint](../detections/rules/ai_attack_framework_process_execution.yaml) (`T1059.004, T1059.006, T1046`)
- **Detection:** [LLM API Traffic Alongside Bursts of Reconnaissance Tools on One Device](../detections/rules/ai_attack_mcp_llm_api_with_recon_tools.yaml) (`T1046, T1087, T1071.001`)
- **Detection:** [AI Agent Runtime Orchestrating Several Offensive Tools at Machine Speed](../detections/rules/ai_attack_mcp_multi_tool_orchestration.yaml) (`T1059.004, T1059.006, T1059.007, T1046`)
- **Detection:** [Offensive MCP Server or Bridge Listening for Tool Requests](../detections/rules/ai_attack_mcp_offensive_server.yaml) (`T1059, T1071.001`)
- **Detection:** [Scripting Runtime Spawning Shells in a Machine-Speed Feedback Loop](../detections/rules/ai_attack_mcp_shell_feedback_loop.yaml) (`T1059.001, T1059.003, T1059.004, T1059.006`)
- **Detection:** [Vite Dev Server Node Process Touched AI Agent or Cloud Credential Files](../detections/rules/ai_attack_vite_credential_access.yaml) (`T1552.001, T1552.004`)
- **Detection:** [Vite Dev Server CVE-2026-140097 Exploitation Attempt in Web Logs](../detections/rules/ai_attack_vite_cve_2026_140097_probes.yaml) (`T1190, T1059.007`)
- **Detection:** [Vite Dev Server Started on a Network Interface](../detections/rules/ai_attack_vite_exposed_dev_server.yaml) (`T1190`)
- **Detection:** [Vite Dev Server Node Process Connected to an Unexpected Public Address](../detections/rules/ai_attack_vite_public_network.yaml) (`T1071.001, T1041`)
- **Detection:** [Vite Dev Server Node Process Started a Shell or Download Tool](../detections/rules/ai_attack_vite_shell_spawned.yaml) (`T1059.001, T1059.003, T1059.004, T1059.007`)
- **Detection:** [Machine-Speed WAF Probing Across Several Attack Categories From One Address](../detections/rules/ai_attack_waf_multi_category_probing.yaml) (`T1595.002, T1190`)
- **Detection:** [Autonomous AI Pentest Framework User Agent or Canary Probe Path in Web Logs](../detections/rules/ai_attack_web_agentic_user_agents.yaml) (`T1595.002, T1595.003, T1190`)
- **Detection:** [Automated API Schema, Source Map and Configuration File Harvesting From One Address](../detections/rules/ai_attack_web_api_recon_harvesting.yaml) (`T1595.002, T1595.003, T1083`)
- **Detection:** [Password-Protected Archive Staging for Data Exfiltration](../detections/rules/apt_archive_staging_exfil.yaml) (`T1560.001`)
- **Detection:** [LSASS Memory Dump via Comsvcs or Native Dump Utilities](../detections/rules/apt_lsass_memory_access.yaml) (`T1003.001`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added via Command Line](../detections/rules/crypter_defender_exclusion_tampering.yaml) (`T1027, T1112`)
- **Detection:** [Web Server Process Spawning Command Shell (Web Shell Follow-On)](../detections/rules/edge_citrix_webshell_followup.yaml) (`T1190, T1505.003`)
- **Detection:** [High-Risk OAuth Permission Consent Granted in Microsoft Entra ID](../detections/rules/identity_ai_high_risk_oauth_consent.yaml) (`T1528, T1550.001`)
- **Detection:** [Credential Added to Microsoft Entra ID Application or Service Principal](../detections/rules/identity_ai_service_app_credential_add.yaml) (`T1098.001`)
- **Detection:** [Certutil Abuse for Remote File Download or Decoding](../detections/rules/lotl_certutil_remote_download.yaml) (`T1105`)
- **Detection:** [Encoded PowerShell Execution via Living off the Land](../detections/rules/lotl_encoded_powershell.yaml) (`T1059.001`)
- **Detection:** [Netsh Portproxy Tunnel Configuration](../detections/rules/lotl_netsh_portproxy_tunnel.yaml) (`T1090.001`)
- **Detection:** [Suspicious Scheduled Task Creation Invoking Script Engine](../detections/rules/lotl_schtasks_suspicious_persistence.yaml) (`T1053.005`)
- **Detection:** [Volume Shadow Copy Deletion via Native Utilities](../detections/rules/lotl_vssadmin_shadow_delete.yaml) (`T1490`)
- **Detection:** [Remote Process Creation via WMIC](../detections/rules/lotl_wmic_remote_process_create.yaml) (`T1047`)
- **Detection:** [Suspicious Exchange Online Inbox Forwarding or Hiding Rule Created](../detections/rules/phishing_inbox_forwarding_rule.yaml) (`T1114.003, T1566.002, T1564.008`)
- **Detection:** [High-Risk Cloud Sign-In Without Phishing-Resistant MFA](../detections/rules/phishing_signin_token_anomaly.yaml) (`T1078.004, T1528`)
- **Detection:** [AD CS: Requester-Supplied Subject Alternative Name or Certificate Template Change](../detections/rules/soc_ad_adcs_san_or_template_change.yaml) (`T1649`)
- **Detection:** [AD FS Token Signing Key Container Read by a New Account](../detections/rules/soc_ad_adfs_dkm_key_read.yaml) (`T1552, T1552.004, T1606, T1606.002`)
- **Detection:** [AdminSDHolder or Domain Root Permissions Changed](../detections/rules/soc_ad_adminsdholder_acl_change.yaml) (`T1222, T1222.001, T1098`)
- **Detection:** [AS-REP Roasting: Kerberos Ticket Issued Without Pre-Authentication From a New Source](../detections/rules/soc_ad_asrep_roasting.yaml) (`T1558, T1558.004`)
- **Detection:** [DCSync: Directory Replication Rights Used by an Account That Is Not a Domain Controller](../detections/rules/soc_ad_dcsync_replication_rights.yaml) (`T1003, T1003.006`)
- **Detection:** [DCSync: Replication RPC Call From an Unapproved Account or Address](../detections/rules/soc_ad_dcsync_rpc_call.yaml) (`T1003, T1003.006`)
- **Detection:** [Kerberos Delegation Granted or Pre-Authentication Disabled on an Account](../detections/rules/soc_ad_delegation_or_preauth_change.yaml) (`T1098, T1558, T1134, T1134.001`)
- **Detection:** [First Certificate-Based Kerberos Logon for an Account](../detections/rules/soc_ad_first_certificate_logon.yaml) (`T1649, T1558`)
- **Detection:** [Group Policy Changed to Run Code or Edited by a New Account](../detections/rules/soc_ad_gpo_code_execution.yaml) (`T1484, T1484.001, T1053, T1053.005`)
- **Detection:** [Kerberoasting: Burst of Service Tickets for User-Based Service Accounts](../detections/rules/soc_ad_kerberoasting.yaml) (`T1558, T1558.003`)
- **Detection:** [Computer Account Created by an Unusual User or Renamed Without a Trailing Dollar Sign](../detections/rules/soc_ad_machine_account_abuse.yaml) (`T1136, T1136.002, T1078, T1078.002`)
- **Detection:** [Active Directory Database Theft With Shadow Copy or Ntdsutil on a Domain Controller](../detections/rules/soc_ad_ntds_theft_on_dc.yaml) (`T1003, T1003.003`)
- **Detection:** [On-Premises Password Spray Against Active Directory Accounts](../detections/rules/soc_ad_password_spray.yaml) (`T1110, T1110.003`)
- **Detection:** [Member Added to a Privileged Active Directory Group](../detections/rules/soc_ad_privileged_group_member_added.yaml) (`T1098`)
- **Detection:** [Windows Security Log Cleared or Audit Policy Subcategory Disabled](../detections/rules/soc_ad_security_log_cleared.yaml) (`T1685, T1685.001, T1685.005`)
- **Detection:** [Shadow Credentials: Key Credential Written to an Account by Another Account](../detections/rules/soc_ad_shadow_credentials.yaml) (`T1556, T1098`)
- **Detection:** [SID History Added to an Active Directory Account](../detections/rules/soc_ad_sid_history_added.yaml) (`T1134, T1134.005`)
- **Detection:** [Kubernetes Cluster Credentials Requested or Cluster Access Weakened](../detections/rules/soc_azure_aks_admin_credentials.yaml) (`T1552.007, T1609, T1578.005`)
- **Detection:** [Anonymous or Refused Requests to a Kubernetes API Server](../detections/rules/soc_azure_aks_api_probing.yaml) (`T1613, T1190`)
- **Detection:** [Cluster Administrator or Wildcard Role Bound in Kubernetes](../detections/rules/soc_azure_aks_cluster_admin_binding.yaml) (`T1098.006`)
- **Detection:** [Interactive Command Run in a Kubernetes Pod](../detections/rules/soc_azure_aks_pod_exec.yaml) (`T1609`)
- **Detection:** [Privileged or Host-Access Workload Created in Kubernetes](../detections/rules/soc_azure_aks_privileged_pod.yaml) (`T1610, T1611`)
- **Detection:** [Kubernetes Secrets Enumerated or Service Account Token Requested](../detections/rules/soc_azure_aks_secret_enumeration.yaml) (`T1552.007, T1528`)
- **Detection:** [Azure App Service or Function App Secrets Retrieved or Publishing Access Changed](../detections/rules/soc_azure_app_service_credentials_accessed.yaml) (`T1552.001, T1098.001`)
- **Detection:** [App Service Deployment Console or Web Shell Path Used From an Unexpected Address](../detections/rules/soc_azure_app_service_kudu_or_webshell.yaml) (`T1505.003, T1651`)
- **Detection:** [Azure Resource Manager Changes From an Address New for That Identity](../detections/rules/soc_azure_arm_new_caller_ip.yaml) (`T1078.004`)
- **Detection:** [Azure Resource Manager Reconnaissance Burst by One Identity](../detections/rules/soc_azure_arm_recon_burst.yaml) (`T1580, T1526`)
- **Detection:** [Automation Runbook, Webhook or Logic App Workflow Changed](../detections/rules/soc_azure_automation_runbook.yaml) (`T1546, T1651, T1053`)
- **Detection:** [Azure Backup Security Settings Weakened or Policy Changed](../detections/rules/soc_azure_backup_config_changed.yaml) (`T1490`)
- **Detection:** [Azure Backup Protection Removed](../detections/rules/soc_azure_backup_deleted.yaml) (`T1490`)
- **Detection:** [Azure Cloud Shell Used From a New IP Address](../detections/rules/soc_azure_cloud_shell_new_ip.yaml) (`T1078.004, T1651`)
- **Detection:** [Azure Container Registry Admin User, Anonymous Pull, Token or Image Import Change](../detections/rules/soc_azure_container_registry_exposed.yaml) (`T1525, T1098.001`)
- **Detection:** [Azure Custom Role Created or Updated With Dangerous Permissions](../detections/rules/soc_azure_custom_role_dangerous_actions.yaml) (`T1098.003`)
- **Detection:** [Azure Database or Cache Opened to the Internet or Local Authentication Enabled](../detections/rules/soc_azure_database_exposed.yaml) (`T1686.001`)
- **Detection:** [Azure DDoS Protection Plan or Policy Deleted](../detections/rules/soc_azure_ddos_protection_removed.yaml) (`T1686.001`)
- **Detection:** [Defender for Cloud Alert on a Storage, Key Vault or Database Resource](../detections/rules/soc_azure_defender_data_service_alert.yaml) (`T1530, T1555.006`)
- **Detection:** [High-Severity Microsoft Defender for Cloud Alert](../detections/rules/soc_azure_defender_for_cloud_high_alert.yaml) (`T1190, T1078.004`)
- **Detection:** [Defender for Cloud Plan, Protection or Alerting Weakened](../detections/rules/soc_azure_defender_for_cloud_weakened.yaml) (`T1685`)
- **Detection:** [Defender for Cloud JIT Access, Connector or Automation Changed](../detections/rules/soc_azure_defender_jit_or_automation_changed.yaml) (`T1685, T1133`)
- **Detection:** [Azure Deployment Submitted With an Inline Script or Role Assignment](../detections/rules/soc_azure_deployment_script_or_role_template.yaml) (`T1651, T1098.003`)
- **Detection:** [Azure Diagnostic Settings Deleted or Logging Turned Off](../detections/rules/soc_azure_diagnostic_settings_deleted.yaml) (`T1685.002`)
- **Detection:** [Virtual Machine Disk or Snapshot Exported](../detections/rules/soc_azure_disk_export.yaml) (`T1537, T1578.001`)
- **Detection:** [Credential Added to a Managed Identity](../detections/rules/soc_azure_federated_credential_added.yaml) (`T1098.001`)
- **Detection:** [Key Vault Access Changed, Protection Weakened or Vault Deleted](../detections/rules/soc_azure_key_vault_access_changed.yaml) (`T1555.006, T1686.001`)
- **Detection:** [Key Vault Access Denied Spike for One Principal](../detections/rules/soc_azure_key_vault_access_denied_spike.yaml) (`T1526, T1555.006`)
- **Detection:** [Bulk Reading of Key Vault Secrets](../detections/rules/soc_azure_key_vault_bulk_read.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets or Keys Read by a New Principal](../detections/rules/soc_azure_key_vault_new_reader.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets Read Soon After a Risky Sign-In](../detections/rules/soc_azure_key_vault_read_after_risky_signin.yaml) (`T1555.006, T1078.004`)
- **Detection:** [Key Vault Secret, Key or Certificate Deleted or Purged](../detections/rules/soc_azure_key_vault_secret_deleted.yaml) (`T1485`)
- **Detection:** [Azure Lighthouse Cross-Tenant Delegation Created or Removed](../detections/rules/soc_azure_lighthouse_delegation.yaml) (`T1199, T1098.003`)
- **Detection:** [Azure Resource Lock or Policy Assignment Removed or Not Enforced](../detections/rules/soc_azure_lock_or_policy_deleted.yaml) (`T1685`)
- **Detection:** [Log Analytics Workspace, Table or Data Purged](../detections/rules/soc_azure_log_workspace_deleted.yaml) (`T1685.002, T1485`)
- **Detection:** [Mass Deletion of Azure Resources](../detections/rules/soc_azure_mass_resource_deletion.yaml) (`T1485`)
- **Detection:** [Unusual Virtual Machine Creation, New GPU Size or Compute Quota Increase](../detections/rules/soc_azure_mass_vm_creation.yaml) (`T1496.001, T1578.002`)
- **Detection:** [Azure Monitoring, Alerting or Data Collection Removed](../detections/rules/soc_azure_monitoring_removed.yaml) (`T1685, T1685.002`)
- **Detection:** [Azure Network Security Rule or Firewall Changed](../detections/rules/soc_azure_nsg_or_firewall_changed.yaml) (`T1686.001`)
- **Detection:** [Privileged Role Assigned in Azure](../detections/rules/soc_azure_privileged_role_assignment.yaml) (`T1098.003`)
- **Detection:** [Microsoft Sentinel Rule, Connector or Automation Deleted or Disabled](../detections/rules/soc_azure_sentinel_content_deleted.yaml) (`T1685`)
- **Detection:** [Service Keys or Connection Strings Listed by a New Caller](../detections/rules/soc_azure_service_keys_listed_new_caller.yaml) (`T1552`)
- **Detection:** [Azure SQL Firewall Opened or Security Auditing Changed](../detections/rules/soc_azure_sql_firewall_or_audit_changed.yaml) (`T1686.001, T1685.002`)
- **Detection:** [Anonymous Download of Many Storage Blobs](../detections/rules/soc_azure_storage_anonymous_read.yaml) (`T1530`)
- **Detection:** [Storage Data Copied to or From Another Storage Account](../detections/rules/soc_azure_storage_external_copy.yaml) (`T1537`)
- **Detection:** [Storage Accessed With an Account Key or SAS From a New Address](../detections/rules/soc_azure_storage_key_sas_new_ip.yaml) (`T1530`)
- **Detection:** [Storage Account Keys Listed or SAS Generated by a New Caller](../detections/rules/soc_azure_storage_keys_listed.yaml) (`T1552, T1530`)
- **Detection:** [Mass Deletion or Overwrite of Azure Storage Data](../detections/rules/soc_azure_storage_mass_deletion.yaml) (`T1485, T1486`)
- **Detection:** [Mass Blob Download or Copy Above the Caller's Baseline](../detections/rules/soc_azure_storage_mass_download.yaml) (`T1530, T1567`)
- **Detection:** [Bulk Transfer Tool Used Against a Storage Account for the First Time](../detections/rules/soc_azure_storage_new_transfer_tool.yaml) (`T1567, T1530`)
- **Detection:** [Azure Storage Account Security Configuration Weakened](../detections/rules/soc_azure_storage_public_access_enabled.yaml) (`T1686.001, T1530`)
- **Detection:** [Azure Subscription or Management Group Moved, Transferred or Cancelled](../detections/rules/soc_azure_subscription_hijack.yaml) (`T1666, T1484.002, T1485`)
- **Detection:** [Virtual Machine Password or SSH Key Reset Through Azure](../detections/rules/soc_azure_vm_access_reset.yaml) (`T1098, T1098.004`)
- **Detection:** [Serial Console, Boot Diagnostics or Image Capture Used on a Virtual Machine](../detections/rules/soc_azure_vm_console_or_image_access.yaml) (`T1651, T1021.008`)
- **Detection:** [Medium-Severity Defender for Cloud Workload Alert](../detections/rules/soc_azure_vm_defender_workload_alert.yaml) (`T1651, T1609`)
- **Detection:** [Virtual Machine Extension Added](../detections/rules/soc_azure_vm_extension_added.yaml) (`T1651, T1098`)
- **Detection:** [Managed Identity Token Requested From the Instance Metadata Service by a Command](../detections/rules/soc_azure_vm_imds_token_theft.yaml) (`T1552.005`)
- **Detection:** [Managed Identity Newly Attached to an Azure Compute Resource](../detections/rules/soc_azure_vm_managed_identity_attached.yaml) (`T1098, T1078.004`)
- **Detection:** [Command Run on a Virtual Machine Through Azure](../detections/rules/soc_azure_vm_run_command.yaml) (`T1651`)
- **Detection:** [Azure WAF Policy or Front Door Configuration Changed or Deleted](../detections/rules/soc_azure_waf_or_frontdoor_changed.yaml) (`T1686.001`)
- **Detection:** [Azure DevOps Member Added to an Administrator Group](../detections/rules/soc_devops_admin_group_member_added.yaml) (`T1098`)
- **Detection:** [Azure DevOps Deployment Approval or Check Removed](../detections/rules/soc_devops_approval_check_removed.yaml) (`T1685, T1072`)
- **Detection:** [Azure DevOps Audit Stream Disabled, Deleted or Changed](../detections/rules/soc_devops_audit_stream_disabled.yaml) (`T1685.002`)
- **Detection:** [Azure DevOps Branch Protection Bypassed or Removed](../detections/rules/soc_devops_branch_policy_bypassed.yaml) (`T1685, T1195.002`)
- **Detection:** [Azure DevOps Build Agent or Pool Added by a New Account](../detections/rules/soc_devops_build_agent_new_actor.yaml) (`T1072, T1195.002`)
- **Detection:** [Azure DevOps Repositories, Projects or Pipelines Deleted in Bulk](../detections/rules/soc_devops_bulk_deletion.yaml) (`T1485`)
- **Detection:** [Azure DevOps Extension Installed From a New Publisher](../detections/rules/soc_devops_extension_new_publisher.yaml) (`T1176, T1195.002`)
- **Detection:** [Azure DevOps Organisation Security Policy Changed](../detections/rules/soc_devops_org_policy_changed.yaml) (`T1556, T1685`)
- **Detection:** [Azure DevOps Personal Access Token Found in a Public Repository](../detections/rules/soc_devops_pat_leaked.yaml) (`T1552.001, T1078.004`)
- **Detection:** [Azure DevOps Pipeline Changed by a New Account, Then a Service Connection Ran](../detections/rules/soc_devops_pipeline_change_then_connection.yaml) (`T1072, T1552`)
- **Detection:** [Azure DevOps Service Connection Created, Shared or Opened by a New Account](../detections/rules/soc_devops_service_connection_new_actor.yaml) (`T1098.001, T1552`)
- **Detection:** [Azure DevOps Token Used From a New Address or Created in Bulk](../detections/rules/soc_devops_token_new_address_or_bulk.yaml) (`T1550.001, T1098.001`)
- **Detection:** [Email Bombing of One Recipient](../detections/rules/soc_email_bombing.yaml) (`T1667`)
- **Detection:** [Impersonation or Spoofed Email Delivered](../detections/rules/soc_email_impersonation_delivered.yaml) (`T1684.001, T1684.002, T1566`)
- **Detection:** [Internal Account Sending Phishing or Malware](../detections/rules/soc_email_internal_phish.yaml) (`T1534`)
- **Detection:** [Mailbox Sending an Unusual Volume of External Email](../detections/rules/soc_email_outbound_burst.yaml) (`T1534`)
- **Detection:** [Phishing Link Click Followed by a Sign-In From a New Network](../detections/rules/soc_email_phish_click_new_network_signin.yaml) (`T1566.002, T1557, T1539`)
- **Detection:** [Phishing or Malware Email Delivered to an Inbox](../detections/rules/soc_email_phish_delivered.yaml) (`T1566.002, T1566.001`)
- **Detection:** [User Opened a Phishing or Malware Link](../detections/rules/soc_email_phish_url_click.yaml) (`T1204.001, T1566.002`)
- **Detection:** [QR Code Phishing Delivered to Several Users](../detections/rules/soc_email_qr_code_phish_campaign.yaml) (`T1566.002`)
- **Detection:** [Quarantined Email or File Released in Defender for Office 365](../detections/rules/soc_email_quarantine_released.yaml) (`T1685, T1566`)
- **Detection:** [Risky Attachment Type Delivered From an External Sender](../detections/rules/soc_email_risky_attachment_delivered.yaml) (`T1566.001`)
- **Detection:** [Mailbox Sending Far More Mail Than Its Own Baseline](../detections/rules/soc_email_send_burst_baseline.yaml) (`T1534`)
- **Detection:** [External Teams Message Posing as the Help Desk](../detections/rules/soc_email_teams_external_helpdesk.yaml) (`T1566.003, T1684.001`)
- **Detection:** [External Teams Contact Followed by a Remote Access Tool](../detections/rules/soc_email_teams_external_then_remote_tool.yaml) (`T1566.003, T1219`)
- **Detection:** [First Teams Chat Activity Involving a Guest Account](../detections/rules/soc_email_teams_guest_first_contact.yaml) (`T1566.003`)
- **Detection:** [Malicious Email Could Not Be Removed After Delivery](../detections/rules/soc_email_zap_failed.yaml) (`T1566`)
- **Detection:** [Accessibility Tool Replaced With a Debugger](../detections/rules/soc_endpoint_accessibility_hijack.yaml) (`T1546.008, T1546.012`)
- **Detection:** [High-Risk Attack Surface Reduction Rule Triggered](../detections/rules/soc_endpoint_asr_high_risk_trigger.yaml) (`T1059, T1204`)
- **Detection:** [Non-Browser Process Touching Browser Password, Cookie or Key Stores](../detections/rules/soc_endpoint_browser_credential_store_access.yaml) (`T1555, T1555.003, T1539`)
- **Detection:** [Browser Started With Remote Debugging to Steal Sessions](../detections/rules/soc_endpoint_browser_remote_debugging.yaml) (`T1539`)
- **Detection:** [Named Pipe Used by a Command and Control Framework](../detections/rules/soc_endpoint_c2_named_pipe.yaml) (`T1071, T1559`)
- **Detection:** [ClickFix: Command Pasted Into the Run Dialog](../detections/rules/soc_endpoint_clickfix_paste.yaml) (`T1204.004, T1059.001`)
- **Detection:** [Bulk Transfer Tool Copying Data to Cloud Storage](../detections/rules/soc_endpoint_cloud_exfil_tool.yaml) (`T1567.002, T1048`)
- **Detection:** [Windows Credential Protection Weakened](../detections/rules/soc_endpoint_credential_protection_weakened.yaml) (`T1112`)
- **Detection:** [Active Directory Database or LSASS Memory Dump Written to Disk](../detections/rules/soc_endpoint_credential_store_dump_file.yaml) (`T1003, T1003.001, T1003.003`)
- **Detection:** [Known Credential Theft Tool or Command](../detections/rules/soc_endpoint_credential_tool.yaml) (`T1003, T1558, T1649`)
- **Detection:** [Cryptocurrency Miner Running](../detections/rules/soc_endpoint_cryptominer.yaml) (`T1496.001`)
- **Detection:** [Microsoft Defender Antivirus Protection Turned Off by Command](../detections/rules/soc_endpoint_defender_disabled.yaml) (`T1685`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added Through the Registry](../detections/rules/soc_endpoint_defender_exclusion_registry.yaml) (`T1685, T1112`)
- **Detection:** [Exploit Guard or Controlled Folder Access Blocked Suspicious Activity](../detections/rules/soc_endpoint_defender_exploit_guard_blocked.yaml) (`T1204, T1486`)
- **Detection:** [Microsoft Defender Disabled Through the Registry](../detections/rules/soc_endpoint_defender_policy_registry.yaml) (`T1685, T1112`)
- **Detection:** [Microsoft Defender Failed to Remediate Detected Malware](../detections/rules/soc_endpoint_defender_remediation_failed.yaml) (`T1204.002, T1685`)
- **Detection:** [Tampering With Microsoft Defender Attempted](../detections/rules/soc_endpoint_defender_tamper_attempt.yaml) (`T1685`)
- **Detection:** [Burst of Reconnaissance Commands on One Device](../detections/rules/soc_endpoint_discovery_burst.yaml) (`T1087.002, T1069.002, T1482, T1033`)
- **Detection:** [Kernel Driver Loaded From a User-Writable Folder](../detections/rules/soc_endpoint_driver_from_user_folder.yaml) (`T1068`)
- **Detection:** [VMware ESXi Virtual Machines Killed, Snapshots Removed or Host Hardening Disabled](../detections/rules/soc_endpoint_esxi_ransomware_commands.yaml) (`T1489, T1490, T1685`)
- **Detection:** [Windows Event Log Cleared or Disabled by Command](../detections/rules/soc_endpoint_event_log_cleared.yaml) (`T1685.005, T1685.001`)
- **Detection:** [USN Change Journal or PowerShell History Deleted to Hide Activity](../detections/rules/soc_endpoint_forensic_trace_wiped.yaml) (`T1070, T1070.003, T1070.004`)
- **Detection:** [Windows Firewall Disabled](../detections/rules/soc_endpoint_host_firewall_disabled.yaml) (`T1686.003`)
- **Detection:** [Linux Scheduled Job Created in a System Folder](../detections/rules/soc_endpoint_linux_cron_persistence.yaml) (`T1053.003`)
- **Detection:** [Linux or macOS Download Piped to a Shell](../detections/rules/soc_endpoint_linux_pipe_to_shell.yaml) (`T1059.004, T1105`)
- **Detection:** [Linux or macOS Reverse Shell](../detections/rules/soc_endpoint_linux_reverse_shell.yaml) (`T1059.004, T1059.006`)
- **Detection:** [Linux Password File Read by an Unusual Command](../detections/rules/soc_endpoint_linux_shadow_access.yaml) (`T1003.008`)
- **Detection:** [Account Added to the Local Administrators Group](../detections/rules/soc_endpoint_local_admin_added.yaml) (`T1098.007`)
- **Detection:** [Device Logon Brute Force Followed by Success](../detections/rules/soc_endpoint_logon_bruteforce_success.yaml) (`T1110.001`)
- **Detection:** [System Utility Connecting to the Internet](../detections/rules/soc_endpoint_lolbin_network.yaml) (`T1105, T1218`)
- **Detection:** [Credential Theft From LSASS Blocked or Audited by Attack Surface Reduction](../detections/rules/soc_endpoint_lsass_asr_event.yaml) (`T1003.001`)
- **Detection:** [macOS Script Asking for the User Password](../detections/rules/soc_endpoint_macos_fake_password_prompt.yaml) (`T1056.002, T1059.002`)
- **Detection:** [Same Malware Detected on Several Devices](../detections/rules/soc_endpoint_malware_many_devices.yaml) (`T1204.002, T1570`)
- **Detection:** [Ransomware Precursor: Many Services or Processes Stopped Within Minutes](../detections/rules/soc_endpoint_mass_service_stop.yaml) (`T1489, T1685`)
- **Detection:** [Mshta Running Remote or Inline Script](../detections/rules/soc_endpoint_mshta_remote.yaml) (`T1218.005`)
- **Detection:** [Device With Alerts Across Several Attack Stages](../detections/rules/soc_endpoint_multi_stage_alerts.yaml) (`T1204, T1547`)
- **Detection:** [Remote Access Tool Never Seen in the Organisation Before](../detections/rules/soc_endpoint_new_remote_access_tool.yaml) (`T1219`)
- **Detection:** [Office Application Started a Script Interpreter or Shell](../detections/rules/soc_endpoint_office_child_process.yaml) (`T1204.002, T1566.001`)
- **Detection:** [Portable Node.js Implant or Fake EdgeUpdate Run Key](../detections/rules/soc_endpoint_portable_node_implant.yaml) (`T1059, T1059.007, T1547, T1547.001, T1036, T1036.005`)
- **Detection:** [PowerShell Download and Execute in Memory](../detections/rules/soc_endpoint_powershell_download_cradle.yaml) (`T1059.001, T1105`)
- **Detection:** [PsExec or Similar Remote Service Execution](../detections/rules/soc_endpoint_psexec_lateral.yaml) (`T1569.002, T1021.002`)
- **Detection:** [Ransom Note Written to Many Folders](../detections/rules/soc_endpoint_ransom_note.yaml) (`T1486`)
- **Detection:** [Ransomware: Many Files Renamed by One Process](../detections/rules/soc_endpoint_ransomware_mass_rename.yaml) (`T1486`)
- **Detection:** [Remote Desktop Enabled Through the Registry](../detections/rules/soc_endpoint_rdp_enabled_registry.yaml) (`T1021.001, T1112`)
- **Detection:** [Remote Desktop Logon From a Public Address](../detections/rules/soc_endpoint_rdp_from_internet.yaml) (`T1133, T1021.001`)
- **Detection:** [System Recovery Disabled With Bcdedit or Wbadmin](../detections/rules/soc_endpoint_recovery_disabled.yaml) (`T1490`)
- **Detection:** [Regsvr32 Loading a Remote or Scriptlet File](../detections/rules/soc_endpoint_regsvr32_scriptlet.yaml) (`T1218.010`)
- **Detection:** [Remote Access Tool Running](../detections/rules/soc_endpoint_remote_access_tool.yaml) (`T1219`)
- **Detection:** [One Account Running Remote Commands on Many Devices](../detections/rules/soc_endpoint_remote_exec_fan_out.yaml) (`T1021, T1021.002, T1021.006, T1047, T1569, T1569.002`)
- **Detection:** [Quick Assist or Remote Support Session Followed by Reconnaissance](../detections/rules/soc_endpoint_remote_support_recon.yaml) (`T1566, T1566.004, T1219, T1082, T1033`)
- **Detection:** [Suspicious Program Added to a Run Key](../detections/rules/soc_endpoint_run_key_persistence.yaml) (`T1547.001`)
- **Detection:** [Rundll32 Running Script or a Library From a User Folder](../detections/rules/soc_endpoint_rundll32_suspicious.yaml) (`T1218.011`)
- **Detection:** [Registry Hive Saved to Steal Password Hashes](../detections/rules/soc_endpoint_sam_hive_dump.yaml) (`T1003.002, T1003.004`)
- **Detection:** [Security or Backup Service Stopped or Deleted](../detections/rules/soc_endpoint_security_service_stopped.yaml) (`T1685, T1489`)
- **Detection:** [Defender for Endpoint Sensor Stopped Reporting](../detections/rules/soc_endpoint_sensor_unhealthy.yaml) (`T1685`)
- **Detection:** [User Ran a File After a SmartScreen Warning](../detections/rules/soc_endpoint_smartscreen_override.yaml) (`T1204.002`)
- **Detection:** [One Device Connecting to Many Hosts Over Administrative Ports](../detections/rules/soc_endpoint_smb_fan_out.yaml) (`T1021.002, T1018`)
- **Detection:** [SSH Authorised Keys File Changed](../detections/rules/soc_endpoint_ssh_authorized_keys.yaml) (`T1098.004`)
- **Detection:** [Tunnelling Tool Exposing an Internal Host](../detections/rules/soc_endpoint_tunnel_tool.yaml) (`T1572, T1090`)
- **Detection:** [User Account Control Bypass Through a Registry Hijack](../detections/rules/soc_endpoint_uac_bypass_registry.yaml) (`T1548.002`)
- **Detection:** [Driver Abused to Kill Security Tools Loaded or Registered as a Service](../detections/rules/soc_endpoint_vulnerable_driver.yaml) (`T1068, T1685, T1543, T1543.003`)
- **Detection:** [Remote PowerShell or WinRM Started a Shell](../detections/rules/soc_endpoint_winrm_lateral.yaml) (`T1021.006, T1059.001`)
- **Detection:** [Device Starts Using WinRM Against Several Hosts for the First Time](../detections/rules/soc_endpoint_winrm_new_source.yaml) (`T1021, T1021.006`)
- **Detection:** [WMI Event Subscription Used for Persistence](../detections/rules/soc_endpoint_wmi_event_subscription.yaml) (`T1546.003`)
- **Detection:** [Server Monitoring Agent Stopped Reporting](../detections/rules/soc_health_agent_heartbeat_lost.yaml) (`T1685.002`)
- **Detection:** [Microsoft Sentinel Data Connector or Data Collection Rule Failing](../detections/rules/soc_health_connector_failing.yaml) (`T1685.002`)
- **Detection:** [Large Volume of Logs Read From the Workspace](../detections/rules/soc_health_large_log_export.yaml) (`T1213`)
- **Detection:** [Log Source Silent or Ingestion Dropped Against Its Baseline](../detections/rules/soc_health_log_source_silent.yaml) (`T1685.002`)
- **Detection:** [Same Entity Alerted by Several Security Products](../detections/rules/soc_health_multi_product_alerts.yaml) (`T1204, T1078`)
- **Detection:** [Microsoft Sentinel Analytics Rule, Automation Rule or Playbook Failing](../detections/rules/soc_health_rule_failing.yaml) (`T1685.002`)
- **Detection:** [Microsoft Sentinel Analytics Rule Deleted, Disabled or Changed by a Person](../detections/rules/soc_health_sentinel_rule_changed.yaml) (`T1685`)
- **Detection:** [Administrator Changed Another User's Authentication Methods, Password or Sessions](../detections/rules/soc_identity_admin_changed_user_auth.yaml) (`T1098, T1556.006`)
- **Detection:** [Admin Portal or Management Tool Sign-In Without Conditional Access Enforcement](../detections/rules/soc_identity_admin_portal_no_ca.yaml) (`T1078.004, T1556.009`)
- **Detection:** [Successful Sign-In From an Anonymising Network](../detections/rules/soc_identity_anonymous_ip_success.yaml) (`T1078.004, T1090.003`)
- **Detection:** [Owner Added to an Application or Service Principal](../detections/rules/soc_identity_app_owner_added.yaml) (`T1098.003`)
- **Detection:** [Tenant Authentication Methods, Security Defaults or External User Policy Changed](../detections/rules/soc_identity_auth_methods_policy_changed.yaml) (`T1556.006, T1484`)
- **Detection:** [Break-Glass Account Used](../detections/rules/soc_identity_break_glass_signin.yaml) (`T1078.004`)
- **Detection:** [Entra ID Brute Force Followed by a Successful Sign-In](../detections/rules/soc_identity_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Bulk Reading of BitLocker Recovery Keys](../detections/rules/soc_identity_bulk_bitlocker_key_read.yaml) (`T1552`)
- **Detection:** [Many Devices Registered by One Account](../detections/rules/soc_identity_bulk_device_registration.yaml) (`T1098.005`)
- **Detection:** [Bulk Guest User Invitations](../detections/rules/soc_identity_bulk_guest_invites.yaml) (`T1136.003`)
- **Detection:** [Bulk Password Resets by One Administrator](../detections/rules/soc_identity_bulk_password_reset.yaml) (`T1531, T1098`)
- **Detection:** [Bulk Deletion or Disabling of Entra ID Users, Groups, Roles or Applications](../detections/rules/soc_identity_bulk_user_deletion.yaml) (`T1531`)
- **Detection:** [Conditional Access Block Followed by Success From Another IP Address or Client](../detections/rules/soc_identity_ca_block_then_success.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Device Enrolment Client Used From an Unmanaged Device for Other Resources](../detections/rules/soc_identity_ca_bypass_client_ids.yaml) (`T1528, T1550.001, T1556.009`)
- **Detection:** [Conditional Access Changed by a New Administrator or From a New IP Address](../detections/rules/soc_identity_ca_change_new_actor_or_ip.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Changed or Deleted](../detections/rules/soc_identity_ca_policy_changed.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Disabled, Deleted or Switched to Report-Only](../detections/rules/soc_identity_ca_policy_disabled.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Weakened by New Exclusions or Removed Controls](../detections/rules/soc_identity_ca_policy_weakened.yaml) (`T1556.009`)
- **Detection:** [Cross-Tenant Access, Synchronisation or Multitenant Organisation Trust Changed](../detections/rules/soc_identity_cross_tenant_access_changed.yaml) (`T1484.002, T1199, T1556`)
- **Detection:** [Device Code Sign-In From a New Network or Replayed From Another Network](../detections/rules/soc_identity_device_code_new_network_or_replay.yaml) (`T1528, T1550.001`)
- **Detection:** [Device Code Flow Sign-In](../detections/rules/soc_identity_device_code_signin.yaml) (`T1566.002, T1528`)
- **Detection:** [Sign-In Attempts to Disabled Entra ID Accounts](../detections/rules/soc_identity_disabled_account_signin.yaml) (`T1078.004`)
- **Detection:** [Domain Federation or Authentication Settings Changed](../detections/rules/soc_identity_domain_federation_changed.yaml) (`T1484.002`)
- **Detection:** [Global Administrator Elevated Access to All Azure Subscriptions](../detections/rules/soc_identity_elevated_access_azure.yaml) (`T1098.003`)
- **Detection:** [Broad Microsoft Graph Directory Enumeration](../detections/rules/soc_identity_graph_directory_enumeration.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Directory Reconnaissance Tool Calling Microsoft Graph](../detections/rules/soc_identity_graph_recon_tool.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Guest User Granted a Role, Group Membership or Ownership](../detections/rules/soc_identity_guest_granted_privilege.yaml) (`T1098.003, T1098`)
- **Detection:** [High-Privilege Application Permission Granted](../detections/rules/soc_identity_high_privilege_app_role.yaml) (`T1098.003`)
- **Detection:** [High-Risk or High-Signal User Risk Detected by Entra ID Protection](../detections/rules/soc_identity_high_risk_user.yaml) (`T1078.004, T1557, T1539`)
- **Detection:** [Leaked Credentials Reported for a User](../detections/rules/soc_identity_leaked_credentials.yaml) (`T1110.004`)
- **Detection:** [Successful Legacy Authentication Sign-In](../detections/rules/soc_identity_legacy_auth_success.yaml) (`T1078.004, T1110`)
- **Detection:** [Low and Slow Password Spray Across Interactive and Non-Interactive Sign-Ins](../detections/rules/soc_identity_low_slow_password_spray.yaml) (`T1110.003`)
- **Detection:** [Account Signed In From Three or More Countries in a Day](../detections/rules/soc_identity_many_countries.yaml) (`T1078.004`)
- **Detection:** [Strong Authentication Disabled or Removed for a User](../detections/rules/soc_identity_mfa_disabled_for_user.yaml) (`T1556.006`)
- **Detection:** [Repeated MFA Prompts Denied or Ignored](../detections/rules/soc_identity_mfa_fatigue.yaml) (`T1621`)
- **Detection:** [MFA Prompt Bombing Followed by an Approved Sign-In](../detections/rules/soc_identity_mfa_fatigue_success.yaml) (`T1621, T1078.004`)
- **Detection:** [MFA Method or Device Registered From a New Network or After a Risky Sign-In](../detections/rules/soc_identity_mfa_or_device_registered_new_network.yaml) (`T1556.006, T1098.005`)
- **Detection:** [Named Location or Trusted IP Range Added, Changed or Deleted](../detections/rules/soc_identity_named_location_changed.yaml) (`T1556.009`)
- **Detection:** [Member User Signed In to a Previously Unseen External Tenant](../detections/rules/soc_identity_new_external_tenant_signin.yaml) (`T1078.004, T1537`)
- **Detection:** [Password Spray Against Microsoft Entra ID](../detections/rules/soc_identity_password_spray.yaml) (`T1110.003`)
- **Detection:** [PIM Role Activation Outside Business Hours or From a New IP Address](../detections/rules/soc_identity_pim_activation_unusual.yaml) (`T1078.004, T1098.003`)
- **Detection:** [Privileged Identity Management Alert Disabled](../detections/rules/soc_identity_pim_alert_disabled.yaml) (`T1685`)
- **Detection:** [Permanent Privileged Role Assignment in PIM](../detections/rules/soc_identity_pim_permanent_assignment.yaml) (`T1098.003`)
- **Detection:** [PIM Role Settings Changed](../detections/rules/soc_identity_pim_role_settings_changed.yaml) (`T1484, T1098.003`)
- **Detection:** [Privileged Account Sign-In Without Phishing-Resistant MFA](../detections/rules/soc_identity_privileged_no_phish_resistant_mfa.yaml) (`T1078.004`)
- **Detection:** [Privileged Entra ID Role Assigned Outside PIM](../detections/rules/soc_identity_privileged_role_outside_pim.yaml) (`T1098.003`)
- **Detection:** [Report-Only Conditional Access Policy Would Have Blocked a Successful Sign-In](../detections/rules/soc_identity_report_only_would_block.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Credential Reset by an Administrator Followed by Sign-In From a New IP Address](../detections/rules/soc_identity_reset_then_new_ip_signin.yaml) (`T1098, T1078.004`)
- **Detection:** [User Risk Dismissed or Confirmed Safe by an Administrator](../detections/rules/soc_identity_risk_dismissed.yaml) (`T1685`)
- **Detection:** [Risky User Still Signing In Successfully](../detections/rules/soc_identity_risky_user_still_signing_in.yaml) (`T1078.004`)
- **Detection:** [Sign-In Session Used From Different Networks and Countries](../detections/rules/soc_identity_session_multiple_networks.yaml) (`T1539, T1550.004`)
- **Detection:** [Successful Sign-Ins With No Conditional Access Policy Applied](../detections/rules/soc_identity_signin_no_ca_applied.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Successful Sign-In From Outside Expected Countries](../detections/rules/soc_identity_signin_outside_au_nz.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In From a New Country](../detections/rules/soc_identity_spn_new_country.yaml) (`T1078.004`)
- **Detection:** [Directory Synchronisation Account Signed In From a New IP Address or Application](../detections/rules/soc_identity_sync_account_unusual_signin.yaml) (`T1078.004`)
- **Detection:** [Source Anchor Changed Outside Directory Sync, Hard Match Blocked or Sync Takeover Protection Changed](../detections/rules/soc_identity_syncjacking_source_anchor.yaml) (`T1078.004, T1098, T1556.007, T1484`)
- **Detection:** [Temporary Access Pass Created for a User](../detections/rules/soc_identity_temporary_access_pass.yaml) (`T1556.006`)
- **Detection:** [Session Token Theft or Adversary-in-the-Middle Risk Detected](../detections/rules/soc_identity_token_theft_risk.yaml) (`T1539, T1557`)
- **Detection:** [Unbound Tokens or Continuous Access Evaluation Failures for a User](../detections/rules/soc_identity_unbound_token_or_cae.yaml) (`T1528, T1550.001`)
- **Detection:** [Unmanaged Device Signed In to Sensitive Applications](../detections/rules/soc_identity_unmanaged_device_sensitive_app.yaml) (`T1078.004`)
- **Detection:** [Burst of Anonymous Links or External Sharing in SharePoint or OneDrive](../detections/rules/soc_m365_anonymous_links.yaml) (`T1567`)
- **Detection:** [Microsoft 365 Audit Logging Disabled](../detections/rules/soc_m365_audit_disabled.yaml) (`T1685.002`)
- **Detection:** [SharePoint or OneDrive Download Spike Against the User's Own Baseline](../detections/rules/soc_m365_download_spike_baseline.yaml) (`T1213.002, T1530, T1567`)
- **Detection:** [eDiscovery Search, Case or Export Activity](../detections/rules/soc_m365_ediscovery_search.yaml) (`T1114.002, T1213, T1119`)
- **Detection:** [Email Threat Protection Policy Removed or Disabled](../detections/rules/soc_m365_email_protection_weakened.yaml) (`T1685`)
- **Detection:** [Intune Approval Policy, Administrator Role or Security Policy Changed](../detections/rules/soc_m365_intune_guardrail_removed.yaml) (`T1484, T1098`)
- **Detection:** [Several Intune Devices Wiped, Retired or Deleted by One Administrator](../detections/rules/soc_m365_intune_mass_device_wipe.yaml) (`T1561, T1485`)
- **Detection:** [Intune Script, Remediation or App Pushed by an Identity New to It](../detections/rules/soc_m365_intune_script_new_admin.yaml) (`T1072, T1059.001`)
- **Detection:** [Application Reading Many Mailboxes](../detections/rules/soc_m365_mail_items_accessed_app.yaml) (`T1114.002`)
- **Detection:** [Full Access or Send As Granted on a Mailbox](../detections/rules/soc_m365_mailbox_delegation.yaml) (`T1098.002, T1114.002`)
- **Detection:** [Malware Detected in SharePoint, OneDrive or Teams](../detections/rules/soc_m365_malware_file_uploaded.yaml) (`T1080`)
- **Detection:** [Mass Deletion in SharePoint or OneDrive](../detections/rules/soc_m365_mass_deletion.yaml) (`T1485`)
- **Detection:** [Mass Download From SharePoint or OneDrive](../detections/rules/soc_m365_mass_download.yaml) (`T1530, T1213.002`)
- **Detection:** [Application Reading Mail for the First Time in 14 Days](../detections/rules/soc_m365_new_app_reading_mail.yaml) (`T1114.002`)
- **Detection:** [Third-Party OAuth App Mail or File Reads Spike Against Its 14-Day Baseline](../detections/rules/soc_m365_oauth_app_read_spike.yaml) (`T1530, T1114.002, T1199`)
- **Detection:** [External Sharing or Access Policy Changed in SharePoint or Teams](../detections/rules/soc_m365_sharing_policy_weakened.yaml) (`T1685, T1567`)
- **Detection:** [SharePoint Site Collection Administrator Added](../detections/rules/soc_m365_site_admin_added.yaml) (`T1098.003`)
- **Detection:** [Sender, Domain, URL or File Allowed in Defender Tenant Allow List](../detections/rules/soc_m365_tenant_allow_list_added.yaml) (`T1685`)
- **Detection:** [Exchange Mail Flow Rule, Connector or Forwarding Setting Changed](../detections/rules/soc_m365_transport_rule.yaml) (`T1114.003, T1564.008`)
- **Detection:** [Azure Firewall Intrusion Detection High-Severity Match](../detections/rules/soc_network_azure_firewall_idps.yaml) (`T1190, T1071`)
- **Detection:** [Azure Firewall Matched Threat Intelligence](../detections/rules/soc_network_azure_firewall_threat_intel.yaml) (`T1071`)
- **Detection:** [Azure DDoS Protection Mitigation Triggered](../detections/rules/soc_network_ddos_attack_detected.yaml) (`T1498`)
- **Detection:** [Possible DNS Tunnelling](../detections/rules/soc_network_dns_tunnel.yaml) (`T1071.004, T1048`)
- **Detection:** [Azure Front Door Traffic From a Known Malicious Address](../detections/rules/soc_network_frontdoor_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [Azure Front Door Web Application Attack From One Address](../detections/rules/soc_network_frontdoor_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Azure Front Door WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_frontdoor_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [Web Reconnaissance or Path Probing Through Azure Front Door](../detections/rules/soc_network_frontdoor_web_scan.yaml) (`T1595.002, T1595.003`)
- **Detection:** [Linux User Created or Given Administrator Rights](../detections/rules/soc_network_linux_privileged_user.yaml) (`T1136.001, T1098.007`)
- **Detection:** [SSH Brute Force Followed by a Successful Logon](../detections/rules/soc_network_ssh_bruteforce_success.yaml) (`T1110.001, T1078`)
- **Detection:** [DNS Lookup of a Known Malicious Domain](../detections/rules/soc_network_ti_dns_domain.yaml) (`T1071.004`)
- **Detection:** [Device Connected to a Known Malicious Address](../detections/rules/soc_network_ti_endpoint_ip.yaml) (`T1071`)
- **Detection:** [Web Application Attack From One Address](../detections/rules/soc_network_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Application Gateway Traffic From a Known Malicious Address](../detections/rules/soc_network_waf_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [Application Gateway WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [Non-Browser Process Accessing Browser Credential Stores](../detections/rules/waterplum_browser_credential_access.yaml) (`T1555.003`)
- **Detection:** [Suspicious Node.js or Python Developer Runtime Spawning Obfuscated Shell](../detections/rules/waterplum_dev_node_python_c2_spawn.yaml) (`T1059.007, T1059.006`)
- **Detection:** [PHP Runtime Spawning Interactive Shell or Download Utility](../detections/rules/web_php_cgi_child_shell.yaml) (`T1190, T1059.004`)
- **Detection:** [Suspicious PHP Web Shell Script Dropped into Webroot](../detections/rules/web_php_suspicious_file_drop.yaml) (`T1505.003`)
- **Detection:** [High-Privilege Azure Role Assigned to a Service Principal at Broad Scope](../detections/rules/workload_azure_role_assigned.yaml) (`T1098.003`)
- **Detection:** [Service Principal With Several Signs of Compromise](../detections/rules/workload_compromise_score.yaml) (`T1078.004, T1110.001`)
- **Detection:** [Service Principal Blocked by Conditional Access From a New Address](../detections/rules/workload_conditional_access_blocked.yaml) (`T1078.004`)
- **Detection:** [Suspicious Credential Added to an Application or Service Principal](../detections/rules/workload_credential_added.yaml) (`T1098.001`)
- **Detection:** [Service Principal Credential Used From a New Network While Still in Use](../detections/rules/workload_credential_replay.yaml) (`T1078.004`)
- **Detection:** [Sign-In Attempt to a Disabled Service Principal](../detections/rules/workload_disabled_signin.yaml) (`T1078.004`)
- **Detection:** [Dormant or First-Seen Third-Party Service Principal Signed In](../detections/rules/workload_dormant_signin.yaml) (`T1078.004, T1199`)
- **Detection:** [Service Principal Denied by Many Microsoft Graph Endpoints](../detections/rules/workload_graph_permission_probing.yaml) (`T1526`)
- **Detection:** [Service Principal Made a New Kind of Privileged Change Through Microsoft Graph](../detections/rules/workload_graph_privileged_write.yaml) (`T1098.001, T1098.003`)
- **Detection:** [Service Principal Signed In With a New Credential From a New Network or Credential Type](../detections/rules/workload_new_credential_signin.yaml) (`T1098.001, T1078.004`)
- **Detection:** [Service Principal Used Microsoft Graph From a New Network](../detections/rules/workload_new_network_graph_activity.yaml) (`T1078.004, T1098.001, T1087.004, T1114.002`)
- **Detection:** [Workload Identity Accessed a Sensitive Resource for the First Time](../detections/rules/workload_new_resource_access.yaml) (`T1078.004, T1550.001`)
- **Detection:** [Suspicious Owner Added to an Application or Service Principal](../detections/rules/workload_owner_added.yaml) (`T1098`)
- **Detection:** [High-Privilege Permission or Entra Role Granted to a Service Principal](../detections/rules/workload_privileged_grant.yaml) (`T1098.003`)
- **Detection:** [Service Principal Signed In From a New Network or Country](../detections/rules/workload_rare_signin_location.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal or Rising Workload Identity Risk](../detections/rules/workload_risky_service_principal.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal Still Signing In](../detections/rules/workload_risky_signin_continues.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In From a New Address After Repeated Bad Credentials](../detections/rules/workload_secret_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Credential Spray Against Service Principals](../detections/rules/workload_secret_spray.yaml) (`T1110.003, T1110.004, T1078.004`)
- **Detection:** [Service Principal Sign-In Volume Far Above Its Baseline](../detections/rules/workload_signin_volume_spike.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In With an Attack Tool or a New Scripting Client](../detections/rules/workload_suspicious_user_agent.yaml) (`T1078.004`)
- **Detection:** [Service Principal Activity From a Known Malicious Address](../detections/rules/workload_ti_activity.yaml) (`T1078.004`)
- **Detection:** [Service Principal Sign-In From a Known Malicious Address](../detections/rules/workload_ti_signin.yaml) (`T1078.004`)
- **Hunting:** [AI Threats Application Credential Change and Role Assignment by One Identity](../hunting/ai-threats/ai_hunt_app_credential_and_role_change.yaml) (`T1098.001, T1098.003`)
- **Hunting:** [AI Threats Bulk Key Vault Secret Reads Across Vaults](../hunting/ai-threats/ai_hunt_bulk_key_vault_reads.yaml) (`T1555.006`)
- **Hunting:** [AI Threats Local AI Agents With Risky Settings](../hunting/ai-threats/ai_hunt_local_agents_risky_settings.yaml) (`T1059`)
- **Hunting:** [AI Threats Commands Reading Several Kinds of Secret Files](../hunting/ai-threats/ai_hunt_multiple_secret_file_reads.yaml) (`T1552.001, T1552.004, T1003.008`)
- **Hunting:** [AI Threats One IP Address Signing In as Several Service Principals](../hunting/ai-threats/ai_hunt_spn_signins_shared_ip.yaml) (`T1078.004`)
- **Hunting:** [AI Threats Machine-Speed Web Request Bursts and ARTEX User Agents](../hunting/ai-threats/ai_hunt_web_request_bursts.yaml) (`T1595.002, T1595.003`)
- **Hunting:** [AI Threats Web Server Process Running Bursts of Shell Commands](../hunting/ai-threats/ai_hunt_web_server_shell_bursts.yaml) (`T1190, T1059, T1505.003`)
- **Hunting:** [AI Threats Script Files Written by Web or Database Server Processes](../hunting/ai-threats/ai_hunt_web_shell_file_writes.yaml) (`T1505.003`)
- **Hunting:** [Living off the Land BITSAdmin Transfer Activity](../hunting/lotl/lotl_hunt_bitsadmin_transfers.yaml) (`T1197, T1105`)
- **Hunting:** [Living off the Land Curl or Wget Payload Staging to Temp Paths](../hunting/lotl/lotl_hunt_curl_wget_suspicious_staging.yaml) (`T1105`)
- **Hunting:** [Living off the Land Mshta Remote or Inline Script Execution](../hunting/lotl/lotl_hunt_mshta_remote_execution.yaml) (`T1218.005`)
- **Hunting:** [Living off the Land Registry SAM and SYSTEM Hive Extraction](../hunting/lotl/lotl_hunt_reg_sam_system_save.yaml) (`T1003.002`)
- **Hunting:** [Living off the Land Remote Service Creation via SC.exe](../hunting/lotl/lotl_hunt_sc_remote_service_creation.yaml) (`T1543.003, T1021.002`)
- **Hunting:** [Living off the Land SSH or Plink Reverse and SOCKS Tunnelling](../hunting/lotl/lotl_hunt_ssh_remote_port_forward.yaml) (`T1572, T1021.004`)
- **Hunting:** [Living off the Land Windows Event Log Clearing](../hunting/lotl/lotl_hunt_wevtutil_log_clearing.yaml) (`T1685.005`)

#### `ISM-0843`: Application control on workstations

- **Detection:** [ClickFix OpenCode Campaign Unattended OpenCode Agent or Campaign Network Activity](../detections/rules/ai_attack_clickfix_opencode_agent_and_network.yaml) (`T1059.001, T1071.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Fake PDF Viewer Extension and Staging Files](../detections/rules/ai_attack_clickfix_opencode_extension_sideload.yaml) (`T1176.001, T1539, T1005`)
- **Detection:** [ClickFix OpenCode Campaign Installer Run From a Pasted Command](../detections/rules/ai_attack_clickfix_opencode_lure.yaml) (`T1204.004, T1059.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Hidden Scheduled Task Persistence](../detections/rules/ai_attack_clickfix_opencode_task_persistence.yaml) (`T1053.005, T1059.001`)
- **Detection:** [AI Coding Agent Starting Offensive Security Tools](../detections/rules/ai_attack_coding_agent_offensive_tools.yaml) (`T1059, T1046, T1087`)
- **Detection:** [Offensive AI Pentest Stack Started in a Container](../detections/rules/ai_attack_framework_container_runner.yaml) (`T1610`)
- **Detection:** [Autonomous AI Pentest Framework Files or Working Directories Written](../detections/rules/ai_attack_framework_file_artifacts.yaml) (`T1059, T1543.001, T1543.002, T1005`)
- **Detection:** [Autonomous AI Pentest Framework Run on an Endpoint](../detections/rules/ai_attack_framework_process_execution.yaml) (`T1059.004, T1059.006, T1046`)
- **Detection:** [AI Agent Runtime Orchestrating Several Offensive Tools at Machine Speed](../detections/rules/ai_attack_mcp_multi_tool_orchestration.yaml) (`T1059.004, T1059.006, T1059.007, T1046`)
- **Detection:** [Offensive MCP Server or Bridge Listening for Tool Requests](../detections/rules/ai_attack_mcp_offensive_server.yaml) (`T1059, T1071.001`)
- **Detection:** [Scripting Runtime Spawning Shells in a Machine-Speed Feedback Loop](../detections/rules/ai_attack_mcp_shell_feedback_loop.yaml) (`T1059.001, T1059.003, T1059.004, T1059.006`)
- **Detection:** [Vite Dev Server Node Process Started a Shell or Download Tool](../detections/rules/ai_attack_vite_shell_spawned.yaml) (`T1059.001, T1059.003, T1059.004, T1059.007`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added via Command Line](../detections/rules/crypter_defender_exclusion_tampering.yaml) (`T1027, T1112`)
- **Detection:** [Certutil Abuse for Remote File Download or Decoding](../detections/rules/lotl_certutil_remote_download.yaml) (`T1105`)
- **Detection:** [Netsh Portproxy Tunnel Configuration](../detections/rules/lotl_netsh_portproxy_tunnel.yaml) (`T1090.001`)
- **Detection:** [Suspicious Scheduled Task Creation Invoking Script Engine](../detections/rules/lotl_schtasks_suspicious_persistence.yaml) (`T1053.005`)
- **Detection:** [Remote Process Creation via WMIC](../detections/rules/lotl_wmic_remote_process_create.yaml) (`T1047`)
- **Detection:** [Accessibility Tool Replaced With a Debugger](../detections/rules/soc_endpoint_accessibility_hijack.yaml) (`T1546.008, T1546.012`)
- **Detection:** [High-Risk Attack Surface Reduction Rule Triggered](../detections/rules/soc_endpoint_asr_high_risk_trigger.yaml) (`T1059, T1204`)
- **Detection:** [Non-Browser Process Touching Browser Password, Cookie or Key Stores](../detections/rules/soc_endpoint_browser_credential_store_access.yaml) (`T1555, T1555.003, T1539`)
- **Detection:** [Browser Started With Remote Debugging to Steal Sessions](../detections/rules/soc_endpoint_browser_remote_debugging.yaml) (`T1539`)
- **Detection:** [Named Pipe Used by a Command and Control Framework](../detections/rules/soc_endpoint_c2_named_pipe.yaml) (`T1071, T1559`)
- **Detection:** [ClickFix: Command Pasted Into the Run Dialog](../detections/rules/soc_endpoint_clickfix_paste.yaml) (`T1204.004, T1059.001`)
- **Detection:** [Bulk Transfer Tool Copying Data to Cloud Storage](../detections/rules/soc_endpoint_cloud_exfil_tool.yaml) (`T1567.002, T1048`)
- **Detection:** [Known Credential Theft Tool or Command](../detections/rules/soc_endpoint_credential_tool.yaml) (`T1003, T1558, T1649`)
- **Detection:** [Cryptocurrency Miner Running](../detections/rules/soc_endpoint_cryptominer.yaml) (`T1496.001`)
- **Detection:** [Microsoft Defender Antivirus Protection Turned Off by Command](../detections/rules/soc_endpoint_defender_disabled.yaml) (`T1685`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added Through the Registry](../detections/rules/soc_endpoint_defender_exclusion_registry.yaml) (`T1685, T1112`)
- **Detection:** [Exploit Guard or Controlled Folder Access Blocked Suspicious Activity](../detections/rules/soc_endpoint_defender_exploit_guard_blocked.yaml) (`T1204, T1486`)
- **Detection:** [Microsoft Defender Disabled Through the Registry](../detections/rules/soc_endpoint_defender_policy_registry.yaml) (`T1685, T1112`)
- **Detection:** [Tampering With Microsoft Defender Attempted](../detections/rules/soc_endpoint_defender_tamper_attempt.yaml) (`T1685`)
- **Detection:** [Kernel Driver Loaded From a User-Writable Folder](../detections/rules/soc_endpoint_driver_from_user_folder.yaml) (`T1068`)
- **Detection:** [Windows Event Log Cleared or Disabled by Command](../detections/rules/soc_endpoint_event_log_cleared.yaml) (`T1685.005, T1685.001`)
- **Detection:** [Windows Firewall Disabled](../detections/rules/soc_endpoint_host_firewall_disabled.yaml) (`T1686.003`)
- **Detection:** [Linux or macOS Download Piped to a Shell](../detections/rules/soc_endpoint_linux_pipe_to_shell.yaml) (`T1059.004, T1105`)
- **Detection:** [Linux or macOS Reverse Shell](../detections/rules/soc_endpoint_linux_reverse_shell.yaml) (`T1059.004, T1059.006`)
- **Detection:** [Mshta Running Remote or Inline Script](../detections/rules/soc_endpoint_mshta_remote.yaml) (`T1218.005`)
- **Detection:** [Remote Access Tool Never Seen in the Organisation Before](../detections/rules/soc_endpoint_new_remote_access_tool.yaml) (`T1219`)
- **Detection:** [Office Application Started a Script Interpreter or Shell](../detections/rules/soc_endpoint_office_child_process.yaml) (`T1204.002, T1566.001`)
- **Detection:** [Portable Node.js Implant or Fake EdgeUpdate Run Key](../detections/rules/soc_endpoint_portable_node_implant.yaml) (`T1059, T1059.007, T1547, T1547.001, T1036, T1036.005`)
- **Detection:** [PowerShell Download and Execute in Memory](../detections/rules/soc_endpoint_powershell_download_cradle.yaml) (`T1059.001, T1105`)
- **Detection:** [PsExec or Similar Remote Service Execution](../detections/rules/soc_endpoint_psexec_lateral.yaml) (`T1569.002, T1021.002`)
- **Detection:** [Remote Desktop Enabled Through the Registry](../detections/rules/soc_endpoint_rdp_enabled_registry.yaml) (`T1021.001, T1112`)
- **Detection:** [System Recovery Disabled With Bcdedit or Wbadmin](../detections/rules/soc_endpoint_recovery_disabled.yaml) (`T1490`)
- **Detection:** [Regsvr32 Loading a Remote or Scriptlet File](../detections/rules/soc_endpoint_regsvr32_scriptlet.yaml) (`T1218.010`)
- **Detection:** [Remote Access Tool Running](../detections/rules/soc_endpoint_remote_access_tool.yaml) (`T1219`)
- **Detection:** [Suspicious Program Added to a Run Key](../detections/rules/soc_endpoint_run_key_persistence.yaml) (`T1547.001`)
- **Detection:** [Rundll32 Running Script or a Library From a User Folder](../detections/rules/soc_endpoint_rundll32_suspicious.yaml) (`T1218.011`)
- **Detection:** [Registry Hive Saved to Steal Password Hashes](../detections/rules/soc_endpoint_sam_hive_dump.yaml) (`T1003.002, T1003.004`)
- **Detection:** [Security or Backup Service Stopped or Deleted](../detections/rules/soc_endpoint_security_service_stopped.yaml) (`T1685, T1489`)
- **Detection:** [User Ran a File After a SmartScreen Warning](../detections/rules/soc_endpoint_smartscreen_override.yaml) (`T1204.002`)
- **Detection:** [Tunnelling Tool Exposing an Internal Host](../detections/rules/soc_endpoint_tunnel_tool.yaml) (`T1572, T1090`)
- **Detection:** [User Account Control Bypass Through a Registry Hijack](../detections/rules/soc_endpoint_uac_bypass_registry.yaml) (`T1548.002`)
- **Detection:** [Driver Abused to Kill Security Tools Loaded or Registered as a Service](../detections/rules/soc_endpoint_vulnerable_driver.yaml) (`T1068, T1685, T1543, T1543.003`)
- **Detection:** [Remote PowerShell or WinRM Started a Shell](../detections/rules/soc_endpoint_winrm_lateral.yaml) (`T1021.006, T1059.001`)
- **Detection:** [WMI Event Subscription Used for Persistence](../detections/rules/soc_endpoint_wmi_event_subscription.yaml) (`T1546.003`)
- **Detection:** [Malware Detected in SharePoint, OneDrive or Teams](../detections/rules/soc_m365_malware_file_uploaded.yaml) (`T1080`)
- **Detection:** [Suspicious Node.js or Python Developer Runtime Spawning Obfuscated Shell](../detections/rules/waterplum_dev_node_python_c2_spawn.yaml) (`T1059.007, T1059.006`)
- **Hunting:** [AI Threats Local AI Agents With Risky Settings](../hunting/ai-threats/ai_hunt_local_agents_risky_settings.yaml) (`T1059`)
- **Hunting:** [Living off the Land BITSAdmin Transfer Activity](../hunting/lotl/lotl_hunt_bitsadmin_transfers.yaml) (`T1197, T1105`)
- **Hunting:** [Living off the Land Curl or Wget Payload Staging to Temp Paths](../hunting/lotl/lotl_hunt_curl_wget_suspicious_staging.yaml) (`T1105`)
- **Hunting:** [Living off the Land Mshta Remote or Inline Script Execution](../hunting/lotl/lotl_hunt_mshta_remote_execution.yaml) (`T1218.005`)

#### `ISM-1228`: Timely analysis of cyber security events to identify incidents

- **Detection:** [AI Agent Repeatedly Blocked by Conditional Access](../detections/rules/agentid_blocked_by_conditional_access.yaml) (`T1078.004`)
- **Detection:** [Agent Identity Blueprint Signed In With a Client Secret](../detections/rules/agentid_blueprint_secret_signin.yaml) (`T1078.004`)
- **Detection:** [AI Agent Signed In From a New Network](../detections/rules/agentid_new_network_signin.yaml) (`T1078.004`)
- **Detection:** [Tenant-Wide Consent to Let an AI Agent Act for Users](../detections/rules/agentid_tenant_wide_agent_consent.yaml) (`T1528`)
- **Detection:** [ClickFix OpenCode Campaign Unattended OpenCode Agent or Campaign Network Activity](../detections/rules/ai_attack_clickfix_opencode_agent_and_network.yaml) (`T1059.001, T1071.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Fake PDF Viewer Extension and Staging Files](../detections/rules/ai_attack_clickfix_opencode_extension_sideload.yaml) (`T1176.001, T1539, T1005`)
- **Detection:** [ClickFix OpenCode Campaign Installer Run From a Pasted Command](../detections/rules/ai_attack_clickfix_opencode_lure.yaml) (`T1204.004, T1059.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Hidden Scheduled Task Persistence](../detections/rules/ai_attack_clickfix_opencode_task_persistence.yaml) (`T1053.005, T1059.001`)
- **Detection:** [AI Coding Agent Starting Offensive Security Tools](../detections/rules/ai_attack_coding_agent_offensive_tools.yaml) (`T1059, T1046, T1087`)
- **Detection:** [Offensive AI Pentest Stack Started in a Container](../detections/rules/ai_attack_framework_container_runner.yaml) (`T1610`)
- **Detection:** [Autonomous AI Pentest Framework Run on an Endpoint](../detections/rules/ai_attack_framework_process_execution.yaml) (`T1059.004, T1059.006, T1046`)
- **Detection:** [LLM API Traffic Alongside Bursts of Reconnaissance Tools on One Device](../detections/rules/ai_attack_mcp_llm_api_with_recon_tools.yaml) (`T1046, T1087, T1071.001`)
- **Detection:** [AI Agent Runtime Orchestrating Several Offensive Tools at Machine Speed](../detections/rules/ai_attack_mcp_multi_tool_orchestration.yaml) (`T1059.004, T1059.006, T1059.007, T1046`)
- **Detection:** [Offensive MCP Server or Bridge Listening for Tool Requests](../detections/rules/ai_attack_mcp_offensive_server.yaml) (`T1059, T1071.001`)
- **Detection:** [Vite Dev Server Node Process Touched AI Agent or Cloud Credential Files](../detections/rules/ai_attack_vite_credential_access.yaml) (`T1552.001, T1552.004`)
- **Detection:** [Vite Dev Server CVE-2026-140097 Exploitation Attempt in Web Logs](../detections/rules/ai_attack_vite_cve_2026_140097_probes.yaml) (`T1190, T1059.007`)
- **Detection:** [Vite Dev Server Node Process Started a Shell or Download Tool](../detections/rules/ai_attack_vite_shell_spawned.yaml) (`T1059.001, T1059.003, T1059.004, T1059.007`)
- **Detection:** [Machine-Speed WAF Probing Across Several Attack Categories From One Address](../detections/rules/ai_attack_waf_multi_category_probing.yaml) (`T1595.002, T1190`)
- **Detection:** [LSASS Memory Dump via Comsvcs or Native Dump Utilities](../detections/rules/apt_lsass_memory_access.yaml) (`T1003.001`)
- **Detection:** [High-Risk OAuth Permission Consent Granted in Microsoft Entra ID](../detections/rules/identity_ai_high_risk_oauth_consent.yaml) (`T1528, T1550.001`)
- **Detection:** [Remote Process Creation via WMIC](../detections/rules/lotl_wmic_remote_process_create.yaml) (`T1047`)
- **Detection:** [High-Risk Cloud Sign-In Without Phishing-Resistant MFA](../detections/rules/phishing_signin_token_anomaly.yaml) (`T1078.004, T1528`)
- **Detection:** [AD CS: Requester-Supplied Subject Alternative Name or Certificate Template Change](../detections/rules/soc_ad_adcs_san_or_template_change.yaml) (`T1649`)
- **Detection:** [AD FS Token Signing Key Container Read by a New Account](../detections/rules/soc_ad_adfs_dkm_key_read.yaml) (`T1552, T1552.004, T1606, T1606.002`)
- **Detection:** [AdminSDHolder or Domain Root Permissions Changed](../detections/rules/soc_ad_adminsdholder_acl_change.yaml) (`T1222, T1222.001, T1098`)
- **Detection:** [AS-REP Roasting: Kerberos Ticket Issued Without Pre-Authentication From a New Source](../detections/rules/soc_ad_asrep_roasting.yaml) (`T1558, T1558.004`)
- **Detection:** [DCSync: Directory Replication Rights Used by an Account That Is Not a Domain Controller](../detections/rules/soc_ad_dcsync_replication_rights.yaml) (`T1003, T1003.006`)
- **Detection:** [DCSync: Replication RPC Call From an Unapproved Account or Address](../detections/rules/soc_ad_dcsync_rpc_call.yaml) (`T1003, T1003.006`)
- **Detection:** [Kerberos Delegation Granted or Pre-Authentication Disabled on an Account](../detections/rules/soc_ad_delegation_or_preauth_change.yaml) (`T1098, T1558, T1134, T1134.001`)
- **Detection:** [First Certificate-Based Kerberos Logon for an Account](../detections/rules/soc_ad_first_certificate_logon.yaml) (`T1649, T1558`)
- **Detection:** [Group Policy Changed to Run Code or Edited by a New Account](../detections/rules/soc_ad_gpo_code_execution.yaml) (`T1484, T1484.001, T1053, T1053.005`)
- **Detection:** [Kerberoasting: Burst of Service Tickets for User-Based Service Accounts](../detections/rules/soc_ad_kerberoasting.yaml) (`T1558, T1558.003`)
- **Detection:** [Computer Account Created by an Unusual User or Renamed Without a Trailing Dollar Sign](../detections/rules/soc_ad_machine_account_abuse.yaml) (`T1136, T1136.002, T1078, T1078.002`)
- **Detection:** [Active Directory Database Theft With Shadow Copy or Ntdsutil on a Domain Controller](../detections/rules/soc_ad_ntds_theft_on_dc.yaml) (`T1003, T1003.003`)
- **Detection:** [On-Premises Password Spray Against Active Directory Accounts](../detections/rules/soc_ad_password_spray.yaml) (`T1110, T1110.003`)
- **Detection:** [Member Added to a Privileged Active Directory Group](../detections/rules/soc_ad_privileged_group_member_added.yaml) (`T1098`)
- **Detection:** [Windows Security Log Cleared or Audit Policy Subcategory Disabled](../detections/rules/soc_ad_security_log_cleared.yaml) (`T1685, T1685.001, T1685.005`)
- **Detection:** [Shadow Credentials: Key Credential Written to an Account by Another Account](../detections/rules/soc_ad_shadow_credentials.yaml) (`T1556, T1098`)
- **Detection:** [SID History Added to an Active Directory Account](../detections/rules/soc_ad_sid_history_added.yaml) (`T1134, T1134.005`)
- **Detection:** [Kubernetes Cluster Credentials Requested or Cluster Access Weakened](../detections/rules/soc_azure_aks_admin_credentials.yaml) (`T1552.007, T1609, T1578.005`)
- **Detection:** [Anonymous or Refused Requests to a Kubernetes API Server](../detections/rules/soc_azure_aks_api_probing.yaml) (`T1613, T1190`)
- **Detection:** [Privileged or Host-Access Workload Created in Kubernetes](../detections/rules/soc_azure_aks_privileged_pod.yaml) (`T1610, T1611`)
- **Detection:** [Kubernetes Secrets Enumerated or Service Account Token Requested](../detections/rules/soc_azure_aks_secret_enumeration.yaml) (`T1552.007, T1528`)
- **Detection:** [Azure App Service or Function App Secrets Retrieved or Publishing Access Changed](../detections/rules/soc_azure_app_service_credentials_accessed.yaml) (`T1552.001, T1098.001`)
- **Detection:** [App Service Deployment Console or Web Shell Path Used From an Unexpected Address](../detections/rules/soc_azure_app_service_kudu_or_webshell.yaml) (`T1505.003, T1651`)
- **Detection:** [Azure Database or Cache Opened to the Internet or Local Authentication Enabled](../detections/rules/soc_azure_database_exposed.yaml) (`T1686.001`)
- **Detection:** [Defender for Cloud Alert on a Storage, Key Vault or Database Resource](../detections/rules/soc_azure_defender_data_service_alert.yaml) (`T1530, T1555.006`)
- **Detection:** [High-Severity Microsoft Defender for Cloud Alert](../detections/rules/soc_azure_defender_for_cloud_high_alert.yaml) (`T1190, T1078.004`)
- **Detection:** [Virtual Machine Disk or Snapshot Exported](../detections/rules/soc_azure_disk_export.yaml) (`T1537, T1578.001`)
- **Detection:** [Key Vault Access Changed, Protection Weakened or Vault Deleted](../detections/rules/soc_azure_key_vault_access_changed.yaml) (`T1555.006, T1686.001`)
- **Detection:** [Bulk Reading of Key Vault Secrets](../detections/rules/soc_azure_key_vault_bulk_read.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets or Keys Read by a New Principal](../detections/rules/soc_azure_key_vault_new_reader.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets Read Soon After a Risky Sign-In](../detections/rules/soc_azure_key_vault_read_after_risky_signin.yaml) (`T1555.006, T1078.004`)
- **Detection:** [Key Vault Secret, Key or Certificate Deleted or Purged](../detections/rules/soc_azure_key_vault_secret_deleted.yaml) (`T1485`)
- **Detection:** [Unusual Virtual Machine Creation, New GPU Size or Compute Quota Increase](../detections/rules/soc_azure_mass_vm_creation.yaml) (`T1496.001, T1578.002`)
- **Detection:** [Service Keys or Connection Strings Listed by a New Caller](../detections/rules/soc_azure_service_keys_listed_new_caller.yaml) (`T1552`)
- **Detection:** [Azure SQL Firewall Opened or Security Auditing Changed](../detections/rules/soc_azure_sql_firewall_or_audit_changed.yaml) (`T1686.001, T1685.002`)
- **Detection:** [Storage Account Keys Listed or SAS Generated by a New Caller](../detections/rules/soc_azure_storage_keys_listed.yaml) (`T1552, T1530`)
- **Detection:** [Virtual Machine Password or SSH Key Reset Through Azure](../detections/rules/soc_azure_vm_access_reset.yaml) (`T1098, T1098.004`)
- **Detection:** [Medium-Severity Defender for Cloud Workload Alert](../detections/rules/soc_azure_vm_defender_workload_alert.yaml) (`T1651, T1609`)
- **Detection:** [Managed Identity Token Requested From the Instance Metadata Service by a Command](../detections/rules/soc_azure_vm_imds_token_theft.yaml) (`T1552.005`)
- **Detection:** [Command Run on a Virtual Machine Through Azure](../detections/rules/soc_azure_vm_run_command.yaml) (`T1651`)
- **Detection:** [Azure DevOps Member Added to an Administrator Group](../detections/rules/soc_devops_admin_group_member_added.yaml) (`T1098`)
- **Detection:** [Azure DevOps Deployment Approval or Check Removed](../detections/rules/soc_devops_approval_check_removed.yaml) (`T1685, T1072`)
- **Detection:** [Azure DevOps Audit Stream Disabled, Deleted or Changed](../detections/rules/soc_devops_audit_stream_disabled.yaml) (`T1685.002`)
- **Detection:** [Azure DevOps Repositories, Projects or Pipelines Deleted in Bulk](../detections/rules/soc_devops_bulk_deletion.yaml) (`T1485`)
- **Detection:** [Azure DevOps Personal Access Token Found in a Public Repository](../detections/rules/soc_devops_pat_leaked.yaml) (`T1552.001, T1078.004`)
- **Detection:** [Azure DevOps Pipeline Changed by a New Account, Then a Service Connection Ran](../detections/rules/soc_devops_pipeline_change_then_connection.yaml) (`T1072, T1552`)
- **Detection:** [Internal Account Sending Phishing or Malware](../detections/rules/soc_email_internal_phish.yaml) (`T1534`)
- **Detection:** [Phishing Link Click Followed by a Sign-In From a New Network](../detections/rules/soc_email_phish_click_new_network_signin.yaml) (`T1566.002, T1557, T1539`)
- **Detection:** [User Opened a Phishing or Malware Link](../detections/rules/soc_email_phish_url_click.yaml) (`T1204.001, T1566.002`)
- **Detection:** [QR Code Phishing Delivered to Several Users](../detections/rules/soc_email_qr_code_phish_campaign.yaml) (`T1566.002`)
- **Detection:** [Quarantined Email or File Released in Defender for Office 365](../detections/rules/soc_email_quarantine_released.yaml) (`T1685, T1566`)
- **Detection:** [Mailbox Sending Far More Mail Than Its Own Baseline](../detections/rules/soc_email_send_burst_baseline.yaml) (`T1534`)
- **Detection:** [External Teams Contact Followed by a Remote Access Tool](../detections/rules/soc_email_teams_external_then_remote_tool.yaml) (`T1566.003, T1219`)
- **Detection:** [First Teams Chat Activity Involving a Guest Account](../detections/rules/soc_email_teams_guest_first_contact.yaml) (`T1566.003`)
- **Detection:** [Non-Browser Process Touching Browser Password, Cookie or Key Stores](../detections/rules/soc_endpoint_browser_credential_store_access.yaml) (`T1555, T1555.003, T1539`)
- **Detection:** [Browser Started With Remote Debugging to Steal Sessions](../detections/rules/soc_endpoint_browser_remote_debugging.yaml) (`T1539`)
- **Detection:** [Windows Credential Protection Weakened](../detections/rules/soc_endpoint_credential_protection_weakened.yaml) (`T1112`)
- **Detection:** [Active Directory Database or LSASS Memory Dump Written to Disk](../detections/rules/soc_endpoint_credential_store_dump_file.yaml) (`T1003, T1003.001, T1003.003`)
- **Detection:** [Known Credential Theft Tool or Command](../detections/rules/soc_endpoint_credential_tool.yaml) (`T1003, T1558, T1649`)
- **Detection:** [Microsoft Defender Failed to Remediate Detected Malware](../detections/rules/soc_endpoint_defender_remediation_failed.yaml) (`T1204.002, T1685`)
- **Detection:** [VMware ESXi Virtual Machines Killed, Snapshots Removed or Host Hardening Disabled](../detections/rules/soc_endpoint_esxi_ransomware_commands.yaml) (`T1489, T1490, T1685`)
- **Detection:** [USN Change Journal or PowerShell History Deleted to Hide Activity](../detections/rules/soc_endpoint_forensic_trace_wiped.yaml) (`T1070, T1070.003, T1070.004`)
- **Detection:** [Linux Password File Read by an Unusual Command](../detections/rules/soc_endpoint_linux_shadow_access.yaml) (`T1003.008`)
- **Detection:** [Device Logon Brute Force Followed by Success](../detections/rules/soc_endpoint_logon_bruteforce_success.yaml) (`T1110.001`)
- **Detection:** [Credential Theft From LSASS Blocked or Audited by Attack Surface Reduction](../detections/rules/soc_endpoint_lsass_asr_event.yaml) (`T1003.001`)
- **Detection:** [macOS Script Asking for the User Password](../detections/rules/soc_endpoint_macos_fake_password_prompt.yaml) (`T1056.002, T1059.002`)
- **Detection:** [Ransomware Precursor: Many Services or Processes Stopped Within Minutes](../detections/rules/soc_endpoint_mass_service_stop.yaml) (`T1489, T1685`)
- **Detection:** [Remote Access Tool Never Seen in the Organisation Before](../detections/rules/soc_endpoint_new_remote_access_tool.yaml) (`T1219`)
- **Detection:** [Portable Node.js Implant or Fake EdgeUpdate Run Key](../detections/rules/soc_endpoint_portable_node_implant.yaml) (`T1059, T1059.007, T1547, T1547.001, T1036, T1036.005`)
- **Detection:** [Remote Desktop Logon From a Public Address](../detections/rules/soc_endpoint_rdp_from_internet.yaml) (`T1133, T1021.001`)
- **Detection:** [One Account Running Remote Commands on Many Devices](../detections/rules/soc_endpoint_remote_exec_fan_out.yaml) (`T1021, T1021.002, T1021.006, T1047, T1569, T1569.002`)
- **Detection:** [Quick Assist or Remote Support Session Followed by Reconnaissance](../detections/rules/soc_endpoint_remote_support_recon.yaml) (`T1566, T1566.004, T1219, T1082, T1033`)
- **Detection:** [Registry Hive Saved to Steal Password Hashes](../detections/rules/soc_endpoint_sam_hive_dump.yaml) (`T1003.002, T1003.004`)
- **Detection:** [Driver Abused to Kill Security Tools Loaded or Registered as a Service](../detections/rules/soc_endpoint_vulnerable_driver.yaml) (`T1068, T1685, T1543, T1543.003`)
- **Detection:** [Device Starts Using WinRM Against Several Hosts for the First Time](../detections/rules/soc_endpoint_winrm_new_source.yaml) (`T1021, T1021.006`)
- **Detection:** [Admin Portal or Management Tool Sign-In Without Conditional Access Enforcement](../detections/rules/soc_identity_admin_portal_no_ca.yaml) (`T1078.004, T1556.009`)
- **Detection:** [Successful Sign-In From an Anonymising Network](../detections/rules/soc_identity_anonymous_ip_success.yaml) (`T1078.004, T1090.003`)
- **Detection:** [Break-Glass Account Used](../detections/rules/soc_identity_break_glass_signin.yaml) (`T1078.004`)
- **Detection:** [Entra ID Brute Force Followed by a Successful Sign-In](../detections/rules/soc_identity_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Bulk Reading of BitLocker Recovery Keys](../detections/rules/soc_identity_bulk_bitlocker_key_read.yaml) (`T1552`)
- **Detection:** [Conditional Access Block Followed by Success From Another IP Address or Client](../detections/rules/soc_identity_ca_block_then_success.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Device Enrolment Client Used From an Unmanaged Device for Other Resources](../detections/rules/soc_identity_ca_bypass_client_ids.yaml) (`T1528, T1550.001, T1556.009`)
- **Detection:** [Device Code Sign-In From a New Network or Replayed From Another Network](../detections/rules/soc_identity_device_code_new_network_or_replay.yaml) (`T1528, T1550.001`)
- **Detection:** [Device Code Flow Sign-In](../detections/rules/soc_identity_device_code_signin.yaml) (`T1566.002, T1528`)
- **Detection:** [Sign-In Attempts to Disabled Entra ID Accounts](../detections/rules/soc_identity_disabled_account_signin.yaml) (`T1078.004`)
- **Detection:** [Broad Microsoft Graph Directory Enumeration](../detections/rules/soc_identity_graph_directory_enumeration.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Directory Reconnaissance Tool Calling Microsoft Graph](../detections/rules/soc_identity_graph_recon_tool.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Guest User Granted a Role, Group Membership or Ownership](../detections/rules/soc_identity_guest_granted_privilege.yaml) (`T1098.003, T1098`)
- **Detection:** [High-Risk or High-Signal User Risk Detected by Entra ID Protection](../detections/rules/soc_identity_high_risk_user.yaml) (`T1078.004, T1557, T1539`)
- **Detection:** [Leaked Credentials Reported for a User](../detections/rules/soc_identity_leaked_credentials.yaml) (`T1110.004`)
- **Detection:** [Low and Slow Password Spray Across Interactive and Non-Interactive Sign-Ins](../detections/rules/soc_identity_low_slow_password_spray.yaml) (`T1110.003`)
- **Detection:** [Account Signed In From Three or More Countries in a Day](../detections/rules/soc_identity_many_countries.yaml) (`T1078.004`)
- **Detection:** [MFA Method or Device Registered From a New Network or After a Risky Sign-In](../detections/rules/soc_identity_mfa_or_device_registered_new_network.yaml) (`T1556.006, T1098.005`)
- **Detection:** [Member User Signed In to a Previously Unseen External Tenant](../detections/rules/soc_identity_new_external_tenant_signin.yaml) (`T1078.004, T1537`)
- **Detection:** [Password Spray Against Microsoft Entra ID](../detections/rules/soc_identity_password_spray.yaml) (`T1110.003`)
- **Detection:** [PIM Role Activation Outside Business Hours or From a New IP Address](../detections/rules/soc_identity_pim_activation_unusual.yaml) (`T1078.004, T1098.003`)
- **Detection:** [Privileged Identity Management Alert Disabled](../detections/rules/soc_identity_pim_alert_disabled.yaml) (`T1685`)
- **Detection:** [PIM Role Settings Changed](../detections/rules/soc_identity_pim_role_settings_changed.yaml) (`T1484, T1098.003`)
- **Detection:** [Report-Only Conditional Access Policy Would Have Blocked a Successful Sign-In](../detections/rules/soc_identity_report_only_would_block.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Credential Reset by an Administrator Followed by Sign-In From a New IP Address](../detections/rules/soc_identity_reset_then_new_ip_signin.yaml) (`T1098, T1078.004`)
- **Detection:** [User Risk Dismissed or Confirmed Safe by an Administrator](../detections/rules/soc_identity_risk_dismissed.yaml) (`T1685`)
- **Detection:** [Risky User Still Signing In Successfully](../detections/rules/soc_identity_risky_user_still_signing_in.yaml) (`T1078.004`)
- **Detection:** [Sign-In Session Used From Different Networks and Countries](../detections/rules/soc_identity_session_multiple_networks.yaml) (`T1539, T1550.004`)
- **Detection:** [Service Principal Signed In From a New Country](../detections/rules/soc_identity_spn_new_country.yaml) (`T1078.004`)
- **Detection:** [Directory Synchronisation Account Signed In From a New IP Address or Application](../detections/rules/soc_identity_sync_account_unusual_signin.yaml) (`T1078.004`)
- **Detection:** [Source Anchor Changed Outside Directory Sync, Hard Match Blocked or Sync Takeover Protection Changed](../detections/rules/soc_identity_syncjacking_source_anchor.yaml) (`T1078.004, T1098, T1556.007, T1484`)
- **Detection:** [Session Token Theft or Adversary-in-the-Middle Risk Detected](../detections/rules/soc_identity_token_theft_risk.yaml) (`T1539, T1557`)
- **Detection:** [Unbound Tokens or Continuous Access Evaluation Failures for a User](../detections/rules/soc_identity_unbound_token_or_cae.yaml) (`T1528, T1550.001`)
- **Detection:** [Unmanaged Device Signed In to Sensitive Applications](../detections/rules/soc_identity_unmanaged_device_sensitive_app.yaml) (`T1078.004`)
- **Detection:** [Microsoft 365 Audit Logging Disabled](../detections/rules/soc_m365_audit_disabled.yaml) (`T1685.002`)
- **Detection:** [SharePoint or OneDrive Download Spike Against the User's Own Baseline](../detections/rules/soc_m365_download_spike_baseline.yaml) (`T1213.002, T1530, T1567`)
- **Detection:** [eDiscovery Search, Case or Export Activity](../detections/rules/soc_m365_ediscovery_search.yaml) (`T1114.002, T1213, T1119`)
- **Detection:** [Email Threat Protection Policy Removed or Disabled](../detections/rules/soc_m365_email_protection_weakened.yaml) (`T1685`)
- **Detection:** [Several Intune Devices Wiped, Retired or Deleted by One Administrator](../detections/rules/soc_m365_intune_mass_device_wipe.yaml) (`T1561, T1485`)
- **Detection:** [Intune Script, Remediation or App Pushed by an Identity New to It](../detections/rules/soc_m365_intune_script_new_admin.yaml) (`T1072, T1059.001`)
- **Detection:** [Application Reading Many Mailboxes](../detections/rules/soc_m365_mail_items_accessed_app.yaml) (`T1114.002`)
- **Detection:** [Application Reading Mail for the First Time in 14 Days](../detections/rules/soc_m365_new_app_reading_mail.yaml) (`T1114.002`)
- **Detection:** [Third-Party OAuth App Mail or File Reads Spike Against Its 14-Day Baseline](../detections/rules/soc_m365_oauth_app_read_spike.yaml) (`T1530, T1114.002, T1199`)
- **Detection:** [External Sharing or Access Policy Changed in SharePoint or Teams](../detections/rules/soc_m365_sharing_policy_weakened.yaml) (`T1685, T1567`)
- **Detection:** [Sender, Domain, URL or File Allowed in Defender Tenant Allow List](../detections/rules/soc_m365_tenant_allow_list_added.yaml) (`T1685`)
- **Detection:** [Exchange Mail Flow Rule, Connector or Forwarding Setting Changed](../detections/rules/soc_m365_transport_rule.yaml) (`T1114.003, T1564.008`)
- **Detection:** [Azure DDoS Protection Mitigation Triggered](../detections/rules/soc_network_ddos_attack_detected.yaml) (`T1498`)
- **Detection:** [Azure Front Door Traffic From a Known Malicious Address](../detections/rules/soc_network_frontdoor_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [SSH Brute Force Followed by a Successful Logon](../detections/rules/soc_network_ssh_bruteforce_success.yaml) (`T1110.001, T1078`)
- **Detection:** [Application Gateway Traffic From a Known Malicious Address](../detections/rules/soc_network_waf_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [Non-Browser Process Accessing Browser Credential Stores](../detections/rules/waterplum_browser_credential_access.yaml) (`T1555.003`)
- **Detection:** [Service Principal With Several Signs of Compromise](../detections/rules/workload_compromise_score.yaml) (`T1078.004, T1110.001`)
- **Detection:** [Service Principal Blocked by Conditional Access From a New Address](../detections/rules/workload_conditional_access_blocked.yaml) (`T1078.004`)
- **Detection:** [Service Principal Credential Used From a New Network While Still in Use](../detections/rules/workload_credential_replay.yaml) (`T1078.004`)
- **Detection:** [Dormant or First-Seen Third-Party Service Principal Signed In](../detections/rules/workload_dormant_signin.yaml) (`T1078.004, T1199`)
- **Detection:** [Service Principal Signed In With a New Credential From a New Network or Credential Type](../detections/rules/workload_new_credential_signin.yaml) (`T1098.001, T1078.004`)
- **Detection:** [Service Principal Used Microsoft Graph From a New Network](../detections/rules/workload_new_network_graph_activity.yaml) (`T1078.004, T1098.001, T1087.004, T1114.002`)
- **Detection:** [Workload Identity Accessed a Sensitive Resource for the First Time](../detections/rules/workload_new_resource_access.yaml) (`T1078.004, T1550.001`)
- **Detection:** [Service Principal Signed In From a New Network or Country](../detections/rules/workload_rare_signin_location.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal or Rising Workload Identity Risk](../detections/rules/workload_risky_service_principal.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal Still Signing In](../detections/rules/workload_risky_signin_continues.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In From a New Address After Repeated Bad Credentials](../detections/rules/workload_secret_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Credential Spray Against Service Principals](../detections/rules/workload_secret_spray.yaml) (`T1110.003, T1110.004, T1078.004`)
- **Detection:** [Service Principal Sign-In Volume Far Above Its Baseline](../detections/rules/workload_signin_volume_spike.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In With an Attack Tool or a New Scripting Client](../detections/rules/workload_suspicious_user_agent.yaml) (`T1078.004`)
- **Detection:** [Service Principal Activity From a Known Malicious Address](../detections/rules/workload_ti_activity.yaml) (`T1078.004`)
- **Detection:** [Service Principal Sign-In From a Known Malicious Address](../detections/rules/workload_ti_signin.yaml) (`T1078.004`)
- **Hunting:** [AI Threats Bulk Key Vault Secret Reads Across Vaults](../hunting/ai-threats/ai_hunt_bulk_key_vault_reads.yaml) (`T1555.006`)
- **Hunting:** [AI Threats Commands Reading Several Kinds of Secret Files](../hunting/ai-threats/ai_hunt_multiple_secret_file_reads.yaml) (`T1552.001, T1552.004, T1003.008`)
- **Hunting:** [AI Threats One IP Address Signing In as Several Service Principals](../hunting/ai-threats/ai_hunt_spn_signins_shared_ip.yaml) (`T1078.004`)
- **Hunting:** [Living off the Land Registry SAM and SYSTEM Hive Extraction](../hunting/lotl/lotl_hunt_reg_sam_system_save.yaml) (`T1003.002`)
- **Hunting:** [Living off the Land Remote Service Creation via SC.exe](../hunting/lotl/lotl_hunt_sc_remote_service_creation.yaml) (`T1543.003, T1021.002`)

#### `ISM-1405`: Centralised event logging facility

- **Detection:** [AI Agent Added a Credential to an Application](../detections/rules/agentid_agent_changes_credentials.yaml) (`T1098.001`)
- **Detection:** [AI Agent Repeatedly Blocked by Conditional Access](../detections/rules/agentid_blocked_by_conditional_access.yaml) (`T1078.004`)
- **Detection:** [Credential Added to an Agent Identity Blueprint](../detections/rules/agentid_blueprint_credential_added.yaml) (`T1098.001`)
- **Detection:** [Agent Identity Blueprint Signed In With a Client Secret](../detections/rules/agentid_blueprint_secret_signin.yaml) (`T1078.004`)
- **Detection:** [Permission to Control AI Agent Identities Granted](../detections/rules/agentid_control_permission_granted.yaml) (`T1098.003`)
- **Detection:** [AI Agent Signed In From a New Network](../detections/rules/agentid_new_network_signin.yaml) (`T1078.004`)
- **Detection:** [Tenant-Wide Consent to Let an AI Agent Act for Users](../detections/rules/agentid_tenant_wide_agent_consent.yaml) (`T1528`)
- **Detection:** [ClickFix OpenCode Campaign Unattended OpenCode Agent or Campaign Network Activity](../detections/rules/ai_attack_clickfix_opencode_agent_and_network.yaml) (`T1059.001, T1071.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Fake PDF Viewer Extension and Staging Files](../detections/rules/ai_attack_clickfix_opencode_extension_sideload.yaml) (`T1176.001, T1539, T1005`)
- **Detection:** [ClickFix OpenCode Campaign Installer Run From a Pasted Command](../detections/rules/ai_attack_clickfix_opencode_lure.yaml) (`T1204.004, T1059.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Hidden Scheduled Task Persistence](../detections/rules/ai_attack_clickfix_opencode_task_persistence.yaml) (`T1053.005, T1059.001`)
- **Detection:** [AI Coding Agent Starting Offensive Security Tools](../detections/rules/ai_attack_coding_agent_offensive_tools.yaml) (`T1059, T1046, T1087`)
- **Detection:** [Offensive AI Pentest Stack Started in a Container](../detections/rules/ai_attack_framework_container_runner.yaml) (`T1610`)
- **Detection:** [Autonomous AI Pentest Framework Files or Working Directories Written](../detections/rules/ai_attack_framework_file_artifacts.yaml) (`T1059, T1543.001, T1543.002, T1005`)
- **Detection:** [Autonomous AI Pentest Framework Run on an Endpoint](../detections/rules/ai_attack_framework_process_execution.yaml) (`T1059.004, T1059.006, T1046`)
- **Detection:** [LLM API Traffic Alongside Bursts of Reconnaissance Tools on One Device](../detections/rules/ai_attack_mcp_llm_api_with_recon_tools.yaml) (`T1046, T1087, T1071.001`)
- **Detection:** [AI Agent Runtime Orchestrating Several Offensive Tools at Machine Speed](../detections/rules/ai_attack_mcp_multi_tool_orchestration.yaml) (`T1059.004, T1059.006, T1059.007, T1046`)
- **Detection:** [Offensive MCP Server or Bridge Listening for Tool Requests](../detections/rules/ai_attack_mcp_offensive_server.yaml) (`T1059, T1071.001`)
- **Detection:** [Scripting Runtime Spawning Shells in a Machine-Speed Feedback Loop](../detections/rules/ai_attack_mcp_shell_feedback_loop.yaml) (`T1059.001, T1059.003, T1059.004, T1059.006`)
- **Detection:** [Vite Dev Server Node Process Touched AI Agent or Cloud Credential Files](../detections/rules/ai_attack_vite_credential_access.yaml) (`T1552.001, T1552.004`)
- **Detection:** [Vite Dev Server CVE-2026-140097 Exploitation Attempt in Web Logs](../detections/rules/ai_attack_vite_cve_2026_140097_probes.yaml) (`T1190, T1059.007`)
- **Detection:** [Vite Dev Server Started on a Network Interface](../detections/rules/ai_attack_vite_exposed_dev_server.yaml) (`T1190`)
- **Detection:** [Vite Dev Server Node Process Connected to an Unexpected Public Address](../detections/rules/ai_attack_vite_public_network.yaml) (`T1071.001, T1041`)
- **Detection:** [Vite Dev Server Node Process Started a Shell or Download Tool](../detections/rules/ai_attack_vite_shell_spawned.yaml) (`T1059.001, T1059.003, T1059.004, T1059.007`)
- **Detection:** [Machine-Speed WAF Probing Across Several Attack Categories From One Address](../detections/rules/ai_attack_waf_multi_category_probing.yaml) (`T1595.002, T1190`)
- **Detection:** [Autonomous AI Pentest Framework User Agent or Canary Probe Path in Web Logs](../detections/rules/ai_attack_web_agentic_user_agents.yaml) (`T1595.002, T1595.003, T1190`)
- **Detection:** [Automated API Schema, Source Map and Configuration File Harvesting From One Address](../detections/rules/ai_attack_web_api_recon_harvesting.yaml) (`T1595.002, T1595.003, T1083`)
- **Detection:** [Password-Protected Archive Staging for Data Exfiltration](../detections/rules/apt_archive_staging_exfil.yaml) (`T1560.001`)
- **Detection:** [LSASS Memory Dump via Comsvcs or Native Dump Utilities](../detections/rules/apt_lsass_memory_access.yaml) (`T1003.001`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added via Command Line](../detections/rules/crypter_defender_exclusion_tampering.yaml) (`T1027, T1112`)
- **Detection:** [Web Server Process Spawning Command Shell (Web Shell Follow-On)](../detections/rules/edge_citrix_webshell_followup.yaml) (`T1190, T1505.003`)
- **Detection:** [High-Risk OAuth Permission Consent Granted in Microsoft Entra ID](../detections/rules/identity_ai_high_risk_oauth_consent.yaml) (`T1528, T1550.001`)
- **Detection:** [Credential Added to Microsoft Entra ID Application or Service Principal](../detections/rules/identity_ai_service_app_credential_add.yaml) (`T1098.001`)
- **Detection:** [Certutil Abuse for Remote File Download or Decoding](../detections/rules/lotl_certutil_remote_download.yaml) (`T1105`)
- **Detection:** [Encoded PowerShell Execution via Living off the Land](../detections/rules/lotl_encoded_powershell.yaml) (`T1059.001`)
- **Detection:** [Netsh Portproxy Tunnel Configuration](../detections/rules/lotl_netsh_portproxy_tunnel.yaml) (`T1090.001`)
- **Detection:** [Suspicious Scheduled Task Creation Invoking Script Engine](../detections/rules/lotl_schtasks_suspicious_persistence.yaml) (`T1053.005`)
- **Detection:** [Volume Shadow Copy Deletion via Native Utilities](../detections/rules/lotl_vssadmin_shadow_delete.yaml) (`T1490`)
- **Detection:** [Remote Process Creation via WMIC](../detections/rules/lotl_wmic_remote_process_create.yaml) (`T1047`)
- **Detection:** [Suspicious Exchange Online Inbox Forwarding or Hiding Rule Created](../detections/rules/phishing_inbox_forwarding_rule.yaml) (`T1114.003, T1566.002, T1564.008`)
- **Detection:** [High-Risk Cloud Sign-In Without Phishing-Resistant MFA](../detections/rules/phishing_signin_token_anomaly.yaml) (`T1078.004, T1528`)
- **Detection:** [AD CS: Requester-Supplied Subject Alternative Name or Certificate Template Change](../detections/rules/soc_ad_adcs_san_or_template_change.yaml) (`T1649`)
- **Detection:** [AD FS Token Signing Key Container Read by a New Account](../detections/rules/soc_ad_adfs_dkm_key_read.yaml) (`T1552, T1552.004, T1606, T1606.002`)
- **Detection:** [AdminSDHolder or Domain Root Permissions Changed](../detections/rules/soc_ad_adminsdholder_acl_change.yaml) (`T1222, T1222.001, T1098`)
- **Detection:** [AS-REP Roasting: Kerberos Ticket Issued Without Pre-Authentication From a New Source](../detections/rules/soc_ad_asrep_roasting.yaml) (`T1558, T1558.004`)
- **Detection:** [DCSync: Directory Replication Rights Used by an Account That Is Not a Domain Controller](../detections/rules/soc_ad_dcsync_replication_rights.yaml) (`T1003, T1003.006`)
- **Detection:** [DCSync: Replication RPC Call From an Unapproved Account or Address](../detections/rules/soc_ad_dcsync_rpc_call.yaml) (`T1003, T1003.006`)
- **Detection:** [Kerberos Delegation Granted or Pre-Authentication Disabled on an Account](../detections/rules/soc_ad_delegation_or_preauth_change.yaml) (`T1098, T1558, T1134, T1134.001`)
- **Detection:** [First Certificate-Based Kerberos Logon for an Account](../detections/rules/soc_ad_first_certificate_logon.yaml) (`T1649, T1558`)
- **Detection:** [Group Policy Changed to Run Code or Edited by a New Account](../detections/rules/soc_ad_gpo_code_execution.yaml) (`T1484, T1484.001, T1053, T1053.005`)
- **Detection:** [Kerberoasting: Burst of Service Tickets for User-Based Service Accounts](../detections/rules/soc_ad_kerberoasting.yaml) (`T1558, T1558.003`)
- **Detection:** [Computer Account Created by an Unusual User or Renamed Without a Trailing Dollar Sign](../detections/rules/soc_ad_machine_account_abuse.yaml) (`T1136, T1136.002, T1078, T1078.002`)
- **Detection:** [Active Directory Database Theft With Shadow Copy or Ntdsutil on a Domain Controller](../detections/rules/soc_ad_ntds_theft_on_dc.yaml) (`T1003, T1003.003`)
- **Detection:** [On-Premises Password Spray Against Active Directory Accounts](../detections/rules/soc_ad_password_spray.yaml) (`T1110, T1110.003`)
- **Detection:** [Member Added to a Privileged Active Directory Group](../detections/rules/soc_ad_privileged_group_member_added.yaml) (`T1098`)
- **Detection:** [Windows Security Log Cleared or Audit Policy Subcategory Disabled](../detections/rules/soc_ad_security_log_cleared.yaml) (`T1685, T1685.001, T1685.005`)
- **Detection:** [Shadow Credentials: Key Credential Written to an Account by Another Account](../detections/rules/soc_ad_shadow_credentials.yaml) (`T1556, T1098`)
- **Detection:** [SID History Added to an Active Directory Account](../detections/rules/soc_ad_sid_history_added.yaml) (`T1134, T1134.005`)
- **Detection:** [Kubernetes Cluster Credentials Requested or Cluster Access Weakened](../detections/rules/soc_azure_aks_admin_credentials.yaml) (`T1552.007, T1609, T1578.005`)
- **Detection:** [Anonymous or Refused Requests to a Kubernetes API Server](../detections/rules/soc_azure_aks_api_probing.yaml) (`T1613, T1190`)
- **Detection:** [Cluster Administrator or Wildcard Role Bound in Kubernetes](../detections/rules/soc_azure_aks_cluster_admin_binding.yaml) (`T1098.006`)
- **Detection:** [Interactive Command Run in a Kubernetes Pod](../detections/rules/soc_azure_aks_pod_exec.yaml) (`T1609`)
- **Detection:** [Privileged or Host-Access Workload Created in Kubernetes](../detections/rules/soc_azure_aks_privileged_pod.yaml) (`T1610, T1611`)
- **Detection:** [Kubernetes Secrets Enumerated or Service Account Token Requested](../detections/rules/soc_azure_aks_secret_enumeration.yaml) (`T1552.007, T1528`)
- **Detection:** [Azure App Service or Function App Secrets Retrieved or Publishing Access Changed](../detections/rules/soc_azure_app_service_credentials_accessed.yaml) (`T1552.001, T1098.001`)
- **Detection:** [App Service Deployment Console or Web Shell Path Used From an Unexpected Address](../detections/rules/soc_azure_app_service_kudu_or_webshell.yaml) (`T1505.003, T1651`)
- **Detection:** [Azure Resource Manager Changes From an Address New for That Identity](../detections/rules/soc_azure_arm_new_caller_ip.yaml) (`T1078.004`)
- **Detection:** [Azure Resource Manager Reconnaissance Burst by One Identity](../detections/rules/soc_azure_arm_recon_burst.yaml) (`T1580, T1526`)
- **Detection:** [Automation Runbook, Webhook or Logic App Workflow Changed](../detections/rules/soc_azure_automation_runbook.yaml) (`T1546, T1651, T1053`)
- **Detection:** [Azure Backup Security Settings Weakened or Policy Changed](../detections/rules/soc_azure_backup_config_changed.yaml) (`T1490`)
- **Detection:** [Azure Backup Protection Removed](../detections/rules/soc_azure_backup_deleted.yaml) (`T1490`)
- **Detection:** [Azure Cloud Shell Used From a New IP Address](../detections/rules/soc_azure_cloud_shell_new_ip.yaml) (`T1078.004, T1651`)
- **Detection:** [Azure Container Registry Admin User, Anonymous Pull, Token or Image Import Change](../detections/rules/soc_azure_container_registry_exposed.yaml) (`T1525, T1098.001`)
- **Detection:** [Azure Custom Role Created or Updated With Dangerous Permissions](../detections/rules/soc_azure_custom_role_dangerous_actions.yaml) (`T1098.003`)
- **Detection:** [Azure Database or Cache Opened to the Internet or Local Authentication Enabled](../detections/rules/soc_azure_database_exposed.yaml) (`T1686.001`)
- **Detection:** [Azure DDoS Protection Plan or Policy Deleted](../detections/rules/soc_azure_ddos_protection_removed.yaml) (`T1686.001`)
- **Detection:** [Defender for Cloud Alert on a Storage, Key Vault or Database Resource](../detections/rules/soc_azure_defender_data_service_alert.yaml) (`T1530, T1555.006`)
- **Detection:** [High-Severity Microsoft Defender for Cloud Alert](../detections/rules/soc_azure_defender_for_cloud_high_alert.yaml) (`T1190, T1078.004`)
- **Detection:** [Defender for Cloud Plan, Protection or Alerting Weakened](../detections/rules/soc_azure_defender_for_cloud_weakened.yaml) (`T1685`)
- **Detection:** [Defender for Cloud JIT Access, Connector or Automation Changed](../detections/rules/soc_azure_defender_jit_or_automation_changed.yaml) (`T1685, T1133`)
- **Detection:** [Azure Deployment Submitted With an Inline Script or Role Assignment](../detections/rules/soc_azure_deployment_script_or_role_template.yaml) (`T1651, T1098.003`)
- **Detection:** [Azure Diagnostic Settings Deleted or Logging Turned Off](../detections/rules/soc_azure_diagnostic_settings_deleted.yaml) (`T1685.002`)
- **Detection:** [Virtual Machine Disk or Snapshot Exported](../detections/rules/soc_azure_disk_export.yaml) (`T1537, T1578.001`)
- **Detection:** [Credential Added to a Managed Identity](../detections/rules/soc_azure_federated_credential_added.yaml) (`T1098.001`)
- **Detection:** [Key Vault Access Changed, Protection Weakened or Vault Deleted](../detections/rules/soc_azure_key_vault_access_changed.yaml) (`T1555.006, T1686.001`)
- **Detection:** [Key Vault Access Denied Spike for One Principal](../detections/rules/soc_azure_key_vault_access_denied_spike.yaml) (`T1526, T1555.006`)
- **Detection:** [Bulk Reading of Key Vault Secrets](../detections/rules/soc_azure_key_vault_bulk_read.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets or Keys Read by a New Principal](../detections/rules/soc_azure_key_vault_new_reader.yaml) (`T1555.006`)
- **Detection:** [Key Vault Secrets Read Soon After a Risky Sign-In](../detections/rules/soc_azure_key_vault_read_after_risky_signin.yaml) (`T1555.006, T1078.004`)
- **Detection:** [Key Vault Secret, Key or Certificate Deleted or Purged](../detections/rules/soc_azure_key_vault_secret_deleted.yaml) (`T1485`)
- **Detection:** [Azure Lighthouse Cross-Tenant Delegation Created or Removed](../detections/rules/soc_azure_lighthouse_delegation.yaml) (`T1199, T1098.003`)
- **Detection:** [Azure Resource Lock or Policy Assignment Removed or Not Enforced](../detections/rules/soc_azure_lock_or_policy_deleted.yaml) (`T1685`)
- **Detection:** [Log Analytics Workspace, Table or Data Purged](../detections/rules/soc_azure_log_workspace_deleted.yaml) (`T1685.002, T1485`)
- **Detection:** [Mass Deletion of Azure Resources](../detections/rules/soc_azure_mass_resource_deletion.yaml) (`T1485`)
- **Detection:** [Unusual Virtual Machine Creation, New GPU Size or Compute Quota Increase](../detections/rules/soc_azure_mass_vm_creation.yaml) (`T1496.001, T1578.002`)
- **Detection:** [Azure Monitoring, Alerting or Data Collection Removed](../detections/rules/soc_azure_monitoring_removed.yaml) (`T1685, T1685.002`)
- **Detection:** [Azure Network Security Rule or Firewall Changed](../detections/rules/soc_azure_nsg_or_firewall_changed.yaml) (`T1686.001`)
- **Detection:** [Privileged Role Assigned in Azure](../detections/rules/soc_azure_privileged_role_assignment.yaml) (`T1098.003`)
- **Detection:** [Microsoft Sentinel Rule, Connector or Automation Deleted or Disabled](../detections/rules/soc_azure_sentinel_content_deleted.yaml) (`T1685`)
- **Detection:** [Service Keys or Connection Strings Listed by a New Caller](../detections/rules/soc_azure_service_keys_listed_new_caller.yaml) (`T1552`)
- **Detection:** [Azure SQL Firewall Opened or Security Auditing Changed](../detections/rules/soc_azure_sql_firewall_or_audit_changed.yaml) (`T1686.001, T1685.002`)
- **Detection:** [Anonymous Download of Many Storage Blobs](../detections/rules/soc_azure_storage_anonymous_read.yaml) (`T1530`)
- **Detection:** [Storage Data Copied to or From Another Storage Account](../detections/rules/soc_azure_storage_external_copy.yaml) (`T1537`)
- **Detection:** [Storage Accessed With an Account Key or SAS From a New Address](../detections/rules/soc_azure_storage_key_sas_new_ip.yaml) (`T1530`)
- **Detection:** [Storage Account Keys Listed or SAS Generated by a New Caller](../detections/rules/soc_azure_storage_keys_listed.yaml) (`T1552, T1530`)
- **Detection:** [Mass Deletion or Overwrite of Azure Storage Data](../detections/rules/soc_azure_storage_mass_deletion.yaml) (`T1485, T1486`)
- **Detection:** [Mass Blob Download or Copy Above the Caller's Baseline](../detections/rules/soc_azure_storage_mass_download.yaml) (`T1530, T1567`)
- **Detection:** [Bulk Transfer Tool Used Against a Storage Account for the First Time](../detections/rules/soc_azure_storage_new_transfer_tool.yaml) (`T1567, T1530`)
- **Detection:** [Azure Storage Account Security Configuration Weakened](../detections/rules/soc_azure_storage_public_access_enabled.yaml) (`T1686.001, T1530`)
- **Detection:** [Azure Subscription or Management Group Moved, Transferred or Cancelled](../detections/rules/soc_azure_subscription_hijack.yaml) (`T1666, T1484.002, T1485`)
- **Detection:** [Virtual Machine Password or SSH Key Reset Through Azure](../detections/rules/soc_azure_vm_access_reset.yaml) (`T1098, T1098.004`)
- **Detection:** [Serial Console, Boot Diagnostics or Image Capture Used on a Virtual Machine](../detections/rules/soc_azure_vm_console_or_image_access.yaml) (`T1651, T1021.008`)
- **Detection:** [Medium-Severity Defender for Cloud Workload Alert](../detections/rules/soc_azure_vm_defender_workload_alert.yaml) (`T1651, T1609`)
- **Detection:** [Virtual Machine Extension Added](../detections/rules/soc_azure_vm_extension_added.yaml) (`T1651, T1098`)
- **Detection:** [Managed Identity Token Requested From the Instance Metadata Service by a Command](../detections/rules/soc_azure_vm_imds_token_theft.yaml) (`T1552.005`)
- **Detection:** [Managed Identity Newly Attached to an Azure Compute Resource](../detections/rules/soc_azure_vm_managed_identity_attached.yaml) (`T1098, T1078.004`)
- **Detection:** [Command Run on a Virtual Machine Through Azure](../detections/rules/soc_azure_vm_run_command.yaml) (`T1651`)
- **Detection:** [Azure WAF Policy or Front Door Configuration Changed or Deleted](../detections/rules/soc_azure_waf_or_frontdoor_changed.yaml) (`T1686.001`)
- **Detection:** [Azure DevOps Member Added to an Administrator Group](../detections/rules/soc_devops_admin_group_member_added.yaml) (`T1098`)
- **Detection:** [Azure DevOps Deployment Approval or Check Removed](../detections/rules/soc_devops_approval_check_removed.yaml) (`T1685, T1072`)
- **Detection:** [Azure DevOps Audit Stream Disabled, Deleted or Changed](../detections/rules/soc_devops_audit_stream_disabled.yaml) (`T1685.002`)
- **Detection:** [Azure DevOps Branch Protection Bypassed or Removed](../detections/rules/soc_devops_branch_policy_bypassed.yaml) (`T1685, T1195.002`)
- **Detection:** [Azure DevOps Build Agent or Pool Added by a New Account](../detections/rules/soc_devops_build_agent_new_actor.yaml) (`T1072, T1195.002`)
- **Detection:** [Azure DevOps Repositories, Projects or Pipelines Deleted in Bulk](../detections/rules/soc_devops_bulk_deletion.yaml) (`T1485`)
- **Detection:** [Azure DevOps Extension Installed From a New Publisher](../detections/rules/soc_devops_extension_new_publisher.yaml) (`T1176, T1195.002`)
- **Detection:** [Azure DevOps Organisation Security Policy Changed](../detections/rules/soc_devops_org_policy_changed.yaml) (`T1556, T1685`)
- **Detection:** [Azure DevOps Personal Access Token Found in a Public Repository](../detections/rules/soc_devops_pat_leaked.yaml) (`T1552.001, T1078.004`)
- **Detection:** [Azure DevOps Pipeline Changed by a New Account, Then a Service Connection Ran](../detections/rules/soc_devops_pipeline_change_then_connection.yaml) (`T1072, T1552`)
- **Detection:** [Azure DevOps Service Connection Created, Shared or Opened by a New Account](../detections/rules/soc_devops_service_connection_new_actor.yaml) (`T1098.001, T1552`)
- **Detection:** [Azure DevOps Token Used From a New Address or Created in Bulk](../detections/rules/soc_devops_token_new_address_or_bulk.yaml) (`T1550.001, T1098.001`)
- **Detection:** [Email Bombing of One Recipient](../detections/rules/soc_email_bombing.yaml) (`T1667`)
- **Detection:** [Impersonation or Spoofed Email Delivered](../detections/rules/soc_email_impersonation_delivered.yaml) (`T1684.001, T1684.002, T1566`)
- **Detection:** [Internal Account Sending Phishing or Malware](../detections/rules/soc_email_internal_phish.yaml) (`T1534`)
- **Detection:** [Mailbox Sending an Unusual Volume of External Email](../detections/rules/soc_email_outbound_burst.yaml) (`T1534`)
- **Detection:** [Phishing Link Click Followed by a Sign-In From a New Network](../detections/rules/soc_email_phish_click_new_network_signin.yaml) (`T1566.002, T1557, T1539`)
- **Detection:** [Phishing or Malware Email Delivered to an Inbox](../detections/rules/soc_email_phish_delivered.yaml) (`T1566.002, T1566.001`)
- **Detection:** [User Opened a Phishing or Malware Link](../detections/rules/soc_email_phish_url_click.yaml) (`T1204.001, T1566.002`)
- **Detection:** [QR Code Phishing Delivered to Several Users](../detections/rules/soc_email_qr_code_phish_campaign.yaml) (`T1566.002`)
- **Detection:** [Quarantined Email or File Released in Defender for Office 365](../detections/rules/soc_email_quarantine_released.yaml) (`T1685, T1566`)
- **Detection:** [Risky Attachment Type Delivered From an External Sender](../detections/rules/soc_email_risky_attachment_delivered.yaml) (`T1566.001`)
- **Detection:** [Mailbox Sending Far More Mail Than Its Own Baseline](../detections/rules/soc_email_send_burst_baseline.yaml) (`T1534`)
- **Detection:** [External Teams Message Posing as the Help Desk](../detections/rules/soc_email_teams_external_helpdesk.yaml) (`T1566.003, T1684.001`)
- **Detection:** [External Teams Contact Followed by a Remote Access Tool](../detections/rules/soc_email_teams_external_then_remote_tool.yaml) (`T1566.003, T1219`)
- **Detection:** [First Teams Chat Activity Involving a Guest Account](../detections/rules/soc_email_teams_guest_first_contact.yaml) (`T1566.003`)
- **Detection:** [Malicious Email Could Not Be Removed After Delivery](../detections/rules/soc_email_zap_failed.yaml) (`T1566`)
- **Detection:** [Accessibility Tool Replaced With a Debugger](../detections/rules/soc_endpoint_accessibility_hijack.yaml) (`T1546.008, T1546.012`)
- **Detection:** [High-Risk Attack Surface Reduction Rule Triggered](../detections/rules/soc_endpoint_asr_high_risk_trigger.yaml) (`T1059, T1204`)
- **Detection:** [Non-Browser Process Touching Browser Password, Cookie or Key Stores](../detections/rules/soc_endpoint_browser_credential_store_access.yaml) (`T1555, T1555.003, T1539`)
- **Detection:** [Browser Started With Remote Debugging to Steal Sessions](../detections/rules/soc_endpoint_browser_remote_debugging.yaml) (`T1539`)
- **Detection:** [Named Pipe Used by a Command and Control Framework](../detections/rules/soc_endpoint_c2_named_pipe.yaml) (`T1071, T1559`)
- **Detection:** [ClickFix: Command Pasted Into the Run Dialog](../detections/rules/soc_endpoint_clickfix_paste.yaml) (`T1204.004, T1059.001`)
- **Detection:** [Bulk Transfer Tool Copying Data to Cloud Storage](../detections/rules/soc_endpoint_cloud_exfil_tool.yaml) (`T1567.002, T1048`)
- **Detection:** [Windows Credential Protection Weakened](../detections/rules/soc_endpoint_credential_protection_weakened.yaml) (`T1112`)
- **Detection:** [Active Directory Database or LSASS Memory Dump Written to Disk](../detections/rules/soc_endpoint_credential_store_dump_file.yaml) (`T1003, T1003.001, T1003.003`)
- **Detection:** [Known Credential Theft Tool or Command](../detections/rules/soc_endpoint_credential_tool.yaml) (`T1003, T1558, T1649`)
- **Detection:** [Cryptocurrency Miner Running](../detections/rules/soc_endpoint_cryptominer.yaml) (`T1496.001`)
- **Detection:** [Microsoft Defender Antivirus Protection Turned Off by Command](../detections/rules/soc_endpoint_defender_disabled.yaml) (`T1685`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added Through the Registry](../detections/rules/soc_endpoint_defender_exclusion_registry.yaml) (`T1685, T1112`)
- **Detection:** [Exploit Guard or Controlled Folder Access Blocked Suspicious Activity](../detections/rules/soc_endpoint_defender_exploit_guard_blocked.yaml) (`T1204, T1486`)
- **Detection:** [Microsoft Defender Disabled Through the Registry](../detections/rules/soc_endpoint_defender_policy_registry.yaml) (`T1685, T1112`)
- **Detection:** [Microsoft Defender Failed to Remediate Detected Malware](../detections/rules/soc_endpoint_defender_remediation_failed.yaml) (`T1204.002, T1685`)
- **Detection:** [Tampering With Microsoft Defender Attempted](../detections/rules/soc_endpoint_defender_tamper_attempt.yaml) (`T1685`)
- **Detection:** [Burst of Reconnaissance Commands on One Device](../detections/rules/soc_endpoint_discovery_burst.yaml) (`T1087.002, T1069.002, T1482, T1033`)
- **Detection:** [Kernel Driver Loaded From a User-Writable Folder](../detections/rules/soc_endpoint_driver_from_user_folder.yaml) (`T1068`)
- **Detection:** [VMware ESXi Virtual Machines Killed, Snapshots Removed or Host Hardening Disabled](../detections/rules/soc_endpoint_esxi_ransomware_commands.yaml) (`T1489, T1490, T1685`)
- **Detection:** [Windows Event Log Cleared or Disabled by Command](../detections/rules/soc_endpoint_event_log_cleared.yaml) (`T1685.005, T1685.001`)
- **Detection:** [USN Change Journal or PowerShell History Deleted to Hide Activity](../detections/rules/soc_endpoint_forensic_trace_wiped.yaml) (`T1070, T1070.003, T1070.004`)
- **Detection:** [Windows Firewall Disabled](../detections/rules/soc_endpoint_host_firewall_disabled.yaml) (`T1686.003`)
- **Detection:** [Linux Scheduled Job Created in a System Folder](../detections/rules/soc_endpoint_linux_cron_persistence.yaml) (`T1053.003`)
- **Detection:** [Linux or macOS Download Piped to a Shell](../detections/rules/soc_endpoint_linux_pipe_to_shell.yaml) (`T1059.004, T1105`)
- **Detection:** [Linux or macOS Reverse Shell](../detections/rules/soc_endpoint_linux_reverse_shell.yaml) (`T1059.004, T1059.006`)
- **Detection:** [Linux Password File Read by an Unusual Command](../detections/rules/soc_endpoint_linux_shadow_access.yaml) (`T1003.008`)
- **Detection:** [Account Added to the Local Administrators Group](../detections/rules/soc_endpoint_local_admin_added.yaml) (`T1098.007`)
- **Detection:** [Device Logon Brute Force Followed by Success](../detections/rules/soc_endpoint_logon_bruteforce_success.yaml) (`T1110.001`)
- **Detection:** [System Utility Connecting to the Internet](../detections/rules/soc_endpoint_lolbin_network.yaml) (`T1105, T1218`)
- **Detection:** [Credential Theft From LSASS Blocked or Audited by Attack Surface Reduction](../detections/rules/soc_endpoint_lsass_asr_event.yaml) (`T1003.001`)
- **Detection:** [macOS Script Asking for the User Password](../detections/rules/soc_endpoint_macos_fake_password_prompt.yaml) (`T1056.002, T1059.002`)
- **Detection:** [Same Malware Detected on Several Devices](../detections/rules/soc_endpoint_malware_many_devices.yaml) (`T1204.002, T1570`)
- **Detection:** [Ransomware Precursor: Many Services or Processes Stopped Within Minutes](../detections/rules/soc_endpoint_mass_service_stop.yaml) (`T1489, T1685`)
- **Detection:** [Mshta Running Remote or Inline Script](../detections/rules/soc_endpoint_mshta_remote.yaml) (`T1218.005`)
- **Detection:** [Device With Alerts Across Several Attack Stages](../detections/rules/soc_endpoint_multi_stage_alerts.yaml) (`T1204, T1547`)
- **Detection:** [Remote Access Tool Never Seen in the Organisation Before](../detections/rules/soc_endpoint_new_remote_access_tool.yaml) (`T1219`)
- **Detection:** [Office Application Started a Script Interpreter or Shell](../detections/rules/soc_endpoint_office_child_process.yaml) (`T1204.002, T1566.001`)
- **Detection:** [Portable Node.js Implant or Fake EdgeUpdate Run Key](../detections/rules/soc_endpoint_portable_node_implant.yaml) (`T1059, T1059.007, T1547, T1547.001, T1036, T1036.005`)
- **Detection:** [PowerShell Download and Execute in Memory](../detections/rules/soc_endpoint_powershell_download_cradle.yaml) (`T1059.001, T1105`)
- **Detection:** [PsExec or Similar Remote Service Execution](../detections/rules/soc_endpoint_psexec_lateral.yaml) (`T1569.002, T1021.002`)
- **Detection:** [Ransom Note Written to Many Folders](../detections/rules/soc_endpoint_ransom_note.yaml) (`T1486`)
- **Detection:** [Ransomware: Many Files Renamed by One Process](../detections/rules/soc_endpoint_ransomware_mass_rename.yaml) (`T1486`)
- **Detection:** [Remote Desktop Enabled Through the Registry](../detections/rules/soc_endpoint_rdp_enabled_registry.yaml) (`T1021.001, T1112`)
- **Detection:** [Remote Desktop Logon From a Public Address](../detections/rules/soc_endpoint_rdp_from_internet.yaml) (`T1133, T1021.001`)
- **Detection:** [System Recovery Disabled With Bcdedit or Wbadmin](../detections/rules/soc_endpoint_recovery_disabled.yaml) (`T1490`)
- **Detection:** [Regsvr32 Loading a Remote or Scriptlet File](../detections/rules/soc_endpoint_regsvr32_scriptlet.yaml) (`T1218.010`)
- **Detection:** [Remote Access Tool Running](../detections/rules/soc_endpoint_remote_access_tool.yaml) (`T1219`)
- **Detection:** [One Account Running Remote Commands on Many Devices](../detections/rules/soc_endpoint_remote_exec_fan_out.yaml) (`T1021, T1021.002, T1021.006, T1047, T1569, T1569.002`)
- **Detection:** [Quick Assist or Remote Support Session Followed by Reconnaissance](../detections/rules/soc_endpoint_remote_support_recon.yaml) (`T1566, T1566.004, T1219, T1082, T1033`)
- **Detection:** [Suspicious Program Added to a Run Key](../detections/rules/soc_endpoint_run_key_persistence.yaml) (`T1547.001`)
- **Detection:** [Rundll32 Running Script or a Library From a User Folder](../detections/rules/soc_endpoint_rundll32_suspicious.yaml) (`T1218.011`)
- **Detection:** [Registry Hive Saved to Steal Password Hashes](../detections/rules/soc_endpoint_sam_hive_dump.yaml) (`T1003.002, T1003.004`)
- **Detection:** [Security or Backup Service Stopped or Deleted](../detections/rules/soc_endpoint_security_service_stopped.yaml) (`T1685, T1489`)
- **Detection:** [Defender for Endpoint Sensor Stopped Reporting](../detections/rules/soc_endpoint_sensor_unhealthy.yaml) (`T1685`)
- **Detection:** [User Ran a File After a SmartScreen Warning](../detections/rules/soc_endpoint_smartscreen_override.yaml) (`T1204.002`)
- **Detection:** [One Device Connecting to Many Hosts Over Administrative Ports](../detections/rules/soc_endpoint_smb_fan_out.yaml) (`T1021.002, T1018`)
- **Detection:** [SSH Authorised Keys File Changed](../detections/rules/soc_endpoint_ssh_authorized_keys.yaml) (`T1098.004`)
- **Detection:** [Tunnelling Tool Exposing an Internal Host](../detections/rules/soc_endpoint_tunnel_tool.yaml) (`T1572, T1090`)
- **Detection:** [User Account Control Bypass Through a Registry Hijack](../detections/rules/soc_endpoint_uac_bypass_registry.yaml) (`T1548.002`)
- **Detection:** [Driver Abused to Kill Security Tools Loaded or Registered as a Service](../detections/rules/soc_endpoint_vulnerable_driver.yaml) (`T1068, T1685, T1543, T1543.003`)
- **Detection:** [Remote PowerShell or WinRM Started a Shell](../detections/rules/soc_endpoint_winrm_lateral.yaml) (`T1021.006, T1059.001`)
- **Detection:** [Device Starts Using WinRM Against Several Hosts for the First Time](../detections/rules/soc_endpoint_winrm_new_source.yaml) (`T1021, T1021.006`)
- **Detection:** [WMI Event Subscription Used for Persistence](../detections/rules/soc_endpoint_wmi_event_subscription.yaml) (`T1546.003`)
- **Detection:** [Server Monitoring Agent Stopped Reporting](../detections/rules/soc_health_agent_heartbeat_lost.yaml) (`T1685.002`)
- **Detection:** [Microsoft Sentinel Data Connector or Data Collection Rule Failing](../detections/rules/soc_health_connector_failing.yaml) (`T1685.002`)
- **Detection:** [Large Volume of Logs Read From the Workspace](../detections/rules/soc_health_large_log_export.yaml) (`T1213`)
- **Detection:** [Log Source Silent or Ingestion Dropped Against Its Baseline](../detections/rules/soc_health_log_source_silent.yaml) (`T1685.002`)
- **Detection:** [Same Entity Alerted by Several Security Products](../detections/rules/soc_health_multi_product_alerts.yaml) (`T1204, T1078`)
- **Detection:** [Microsoft Sentinel Analytics Rule, Automation Rule or Playbook Failing](../detections/rules/soc_health_rule_failing.yaml) (`T1685.002`)
- **Detection:** [Microsoft Sentinel Analytics Rule Deleted, Disabled or Changed by a Person](../detections/rules/soc_health_sentinel_rule_changed.yaml) (`T1685`)
- **Detection:** [Administrator Changed Another User's Authentication Methods, Password or Sessions](../detections/rules/soc_identity_admin_changed_user_auth.yaml) (`T1098, T1556.006`)
- **Detection:** [Admin Portal or Management Tool Sign-In Without Conditional Access Enforcement](../detections/rules/soc_identity_admin_portal_no_ca.yaml) (`T1078.004, T1556.009`)
- **Detection:** [Successful Sign-In From an Anonymising Network](../detections/rules/soc_identity_anonymous_ip_success.yaml) (`T1078.004, T1090.003`)
- **Detection:** [Owner Added to an Application or Service Principal](../detections/rules/soc_identity_app_owner_added.yaml) (`T1098.003`)
- **Detection:** [Tenant Authentication Methods, Security Defaults or External User Policy Changed](../detections/rules/soc_identity_auth_methods_policy_changed.yaml) (`T1556.006, T1484`)
- **Detection:** [Break-Glass Account Used](../detections/rules/soc_identity_break_glass_signin.yaml) (`T1078.004`)
- **Detection:** [Entra ID Brute Force Followed by a Successful Sign-In](../detections/rules/soc_identity_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Bulk Reading of BitLocker Recovery Keys](../detections/rules/soc_identity_bulk_bitlocker_key_read.yaml) (`T1552`)
- **Detection:** [Many Devices Registered by One Account](../detections/rules/soc_identity_bulk_device_registration.yaml) (`T1098.005`)
- **Detection:** [Bulk Guest User Invitations](../detections/rules/soc_identity_bulk_guest_invites.yaml) (`T1136.003`)
- **Detection:** [Bulk Password Resets by One Administrator](../detections/rules/soc_identity_bulk_password_reset.yaml) (`T1531, T1098`)
- **Detection:** [Bulk Deletion or Disabling of Entra ID Users, Groups, Roles or Applications](../detections/rules/soc_identity_bulk_user_deletion.yaml) (`T1531`)
- **Detection:** [Conditional Access Block Followed by Success From Another IP Address or Client](../detections/rules/soc_identity_ca_block_then_success.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Device Enrolment Client Used From an Unmanaged Device for Other Resources](../detections/rules/soc_identity_ca_bypass_client_ids.yaml) (`T1528, T1550.001, T1556.009`)
- **Detection:** [Conditional Access Changed by a New Administrator or From a New IP Address](../detections/rules/soc_identity_ca_change_new_actor_or_ip.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Changed or Deleted](../detections/rules/soc_identity_ca_policy_changed.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Disabled, Deleted or Switched to Report-Only](../detections/rules/soc_identity_ca_policy_disabled.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Weakened by New Exclusions or Removed Controls](../detections/rules/soc_identity_ca_policy_weakened.yaml) (`T1556.009`)
- **Detection:** [Cross-Tenant Access, Synchronisation or Multitenant Organisation Trust Changed](../detections/rules/soc_identity_cross_tenant_access_changed.yaml) (`T1484.002, T1199, T1556`)
- **Detection:** [Device Code Sign-In From a New Network or Replayed From Another Network](../detections/rules/soc_identity_device_code_new_network_or_replay.yaml) (`T1528, T1550.001`)
- **Detection:** [Device Code Flow Sign-In](../detections/rules/soc_identity_device_code_signin.yaml) (`T1566.002, T1528`)
- **Detection:** [Sign-In Attempts to Disabled Entra ID Accounts](../detections/rules/soc_identity_disabled_account_signin.yaml) (`T1078.004`)
- **Detection:** [Domain Federation or Authentication Settings Changed](../detections/rules/soc_identity_domain_federation_changed.yaml) (`T1484.002`)
- **Detection:** [Global Administrator Elevated Access to All Azure Subscriptions](../detections/rules/soc_identity_elevated_access_azure.yaml) (`T1098.003`)
- **Detection:** [Broad Microsoft Graph Directory Enumeration](../detections/rules/soc_identity_graph_directory_enumeration.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Directory Reconnaissance Tool Calling Microsoft Graph](../detections/rules/soc_identity_graph_recon_tool.yaml) (`T1087.004, T1069.003`)
- **Detection:** [Guest User Granted a Role, Group Membership or Ownership](../detections/rules/soc_identity_guest_granted_privilege.yaml) (`T1098.003, T1098`)
- **Detection:** [High-Privilege Application Permission Granted](../detections/rules/soc_identity_high_privilege_app_role.yaml) (`T1098.003`)
- **Detection:** [High-Risk or High-Signal User Risk Detected by Entra ID Protection](../detections/rules/soc_identity_high_risk_user.yaml) (`T1078.004, T1557, T1539`)
- **Detection:** [Leaked Credentials Reported for a User](../detections/rules/soc_identity_leaked_credentials.yaml) (`T1110.004`)
- **Detection:** [Successful Legacy Authentication Sign-In](../detections/rules/soc_identity_legacy_auth_success.yaml) (`T1078.004, T1110`)
- **Detection:** [Low and Slow Password Spray Across Interactive and Non-Interactive Sign-Ins](../detections/rules/soc_identity_low_slow_password_spray.yaml) (`T1110.003`)
- **Detection:** [Account Signed In From Three or More Countries in a Day](../detections/rules/soc_identity_many_countries.yaml) (`T1078.004`)
- **Detection:** [Strong Authentication Disabled or Removed for a User](../detections/rules/soc_identity_mfa_disabled_for_user.yaml) (`T1556.006`)
- **Detection:** [Repeated MFA Prompts Denied or Ignored](../detections/rules/soc_identity_mfa_fatigue.yaml) (`T1621`)
- **Detection:** [MFA Prompt Bombing Followed by an Approved Sign-In](../detections/rules/soc_identity_mfa_fatigue_success.yaml) (`T1621, T1078.004`)
- **Detection:** [MFA Method or Device Registered From a New Network or After a Risky Sign-In](../detections/rules/soc_identity_mfa_or_device_registered_new_network.yaml) (`T1556.006, T1098.005`)
- **Detection:** [Named Location or Trusted IP Range Added, Changed or Deleted](../detections/rules/soc_identity_named_location_changed.yaml) (`T1556.009`)
- **Detection:** [Member User Signed In to a Previously Unseen External Tenant](../detections/rules/soc_identity_new_external_tenant_signin.yaml) (`T1078.004, T1537`)
- **Detection:** [Password Spray Against Microsoft Entra ID](../detections/rules/soc_identity_password_spray.yaml) (`T1110.003`)
- **Detection:** [PIM Role Activation Outside Business Hours or From a New IP Address](../detections/rules/soc_identity_pim_activation_unusual.yaml) (`T1078.004, T1098.003`)
- **Detection:** [Privileged Identity Management Alert Disabled](../detections/rules/soc_identity_pim_alert_disabled.yaml) (`T1685`)
- **Detection:** [Permanent Privileged Role Assignment in PIM](../detections/rules/soc_identity_pim_permanent_assignment.yaml) (`T1098.003`)
- **Detection:** [PIM Role Settings Changed](../detections/rules/soc_identity_pim_role_settings_changed.yaml) (`T1484, T1098.003`)
- **Detection:** [Privileged Account Sign-In Without Phishing-Resistant MFA](../detections/rules/soc_identity_privileged_no_phish_resistant_mfa.yaml) (`T1078.004`)
- **Detection:** [Privileged Entra ID Role Assigned Outside PIM](../detections/rules/soc_identity_privileged_role_outside_pim.yaml) (`T1098.003`)
- **Detection:** [Report-Only Conditional Access Policy Would Have Blocked a Successful Sign-In](../detections/rules/soc_identity_report_only_would_block.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Credential Reset by an Administrator Followed by Sign-In From a New IP Address](../detections/rules/soc_identity_reset_then_new_ip_signin.yaml) (`T1098, T1078.004`)
- **Detection:** [User Risk Dismissed or Confirmed Safe by an Administrator](../detections/rules/soc_identity_risk_dismissed.yaml) (`T1685`)
- **Detection:** [Risky User Still Signing In Successfully](../detections/rules/soc_identity_risky_user_still_signing_in.yaml) (`T1078.004`)
- **Detection:** [Sign-In Session Used From Different Networks and Countries](../detections/rules/soc_identity_session_multiple_networks.yaml) (`T1539, T1550.004`)
- **Detection:** [Successful Sign-Ins With No Conditional Access Policy Applied](../detections/rules/soc_identity_signin_no_ca_applied.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Successful Sign-In From Outside Expected Countries](../detections/rules/soc_identity_signin_outside_au_nz.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In From a New Country](../detections/rules/soc_identity_spn_new_country.yaml) (`T1078.004`)
- **Detection:** [Directory Synchronisation Account Signed In From a New IP Address or Application](../detections/rules/soc_identity_sync_account_unusual_signin.yaml) (`T1078.004`)
- **Detection:** [Source Anchor Changed Outside Directory Sync, Hard Match Blocked or Sync Takeover Protection Changed](../detections/rules/soc_identity_syncjacking_source_anchor.yaml) (`T1078.004, T1098, T1556.007, T1484`)
- **Detection:** [Temporary Access Pass Created for a User](../detections/rules/soc_identity_temporary_access_pass.yaml) (`T1556.006`)
- **Detection:** [Session Token Theft or Adversary-in-the-Middle Risk Detected](../detections/rules/soc_identity_token_theft_risk.yaml) (`T1539, T1557`)
- **Detection:** [Unbound Tokens or Continuous Access Evaluation Failures for a User](../detections/rules/soc_identity_unbound_token_or_cae.yaml) (`T1528, T1550.001`)
- **Detection:** [Unmanaged Device Signed In to Sensitive Applications](../detections/rules/soc_identity_unmanaged_device_sensitive_app.yaml) (`T1078.004`)
- **Detection:** [Burst of Anonymous Links or External Sharing in SharePoint or OneDrive](../detections/rules/soc_m365_anonymous_links.yaml) (`T1567`)
- **Detection:** [Microsoft 365 Audit Logging Disabled](../detections/rules/soc_m365_audit_disabled.yaml) (`T1685.002`)
- **Detection:** [SharePoint or OneDrive Download Spike Against the User's Own Baseline](../detections/rules/soc_m365_download_spike_baseline.yaml) (`T1213.002, T1530, T1567`)
- **Detection:** [eDiscovery Search, Case or Export Activity](../detections/rules/soc_m365_ediscovery_search.yaml) (`T1114.002, T1213, T1119`)
- **Detection:** [Email Threat Protection Policy Removed or Disabled](../detections/rules/soc_m365_email_protection_weakened.yaml) (`T1685`)
- **Detection:** [Intune Approval Policy, Administrator Role or Security Policy Changed](../detections/rules/soc_m365_intune_guardrail_removed.yaml) (`T1484, T1098`)
- **Detection:** [Several Intune Devices Wiped, Retired or Deleted by One Administrator](../detections/rules/soc_m365_intune_mass_device_wipe.yaml) (`T1561, T1485`)
- **Detection:** [Intune Script, Remediation or App Pushed by an Identity New to It](../detections/rules/soc_m365_intune_script_new_admin.yaml) (`T1072, T1059.001`)
- **Detection:** [Application Reading Many Mailboxes](../detections/rules/soc_m365_mail_items_accessed_app.yaml) (`T1114.002`)
- **Detection:** [Full Access or Send As Granted on a Mailbox](../detections/rules/soc_m365_mailbox_delegation.yaml) (`T1098.002, T1114.002`)
- **Detection:** [Malware Detected in SharePoint, OneDrive or Teams](../detections/rules/soc_m365_malware_file_uploaded.yaml) (`T1080`)
- **Detection:** [Mass Deletion in SharePoint or OneDrive](../detections/rules/soc_m365_mass_deletion.yaml) (`T1485`)
- **Detection:** [Mass Download From SharePoint or OneDrive](../detections/rules/soc_m365_mass_download.yaml) (`T1530, T1213.002`)
- **Detection:** [Application Reading Mail for the First Time in 14 Days](../detections/rules/soc_m365_new_app_reading_mail.yaml) (`T1114.002`)
- **Detection:** [Third-Party OAuth App Mail or File Reads Spike Against Its 14-Day Baseline](../detections/rules/soc_m365_oauth_app_read_spike.yaml) (`T1530, T1114.002, T1199`)
- **Detection:** [External Sharing or Access Policy Changed in SharePoint or Teams](../detections/rules/soc_m365_sharing_policy_weakened.yaml) (`T1685, T1567`)
- **Detection:** [SharePoint Site Collection Administrator Added](../detections/rules/soc_m365_site_admin_added.yaml) (`T1098.003`)
- **Detection:** [Sender, Domain, URL or File Allowed in Defender Tenant Allow List](../detections/rules/soc_m365_tenant_allow_list_added.yaml) (`T1685`)
- **Detection:** [Exchange Mail Flow Rule, Connector or Forwarding Setting Changed](../detections/rules/soc_m365_transport_rule.yaml) (`T1114.003, T1564.008`)
- **Detection:** [Azure Firewall Intrusion Detection High-Severity Match](../detections/rules/soc_network_azure_firewall_idps.yaml) (`T1190, T1071`)
- **Detection:** [Azure Firewall Matched Threat Intelligence](../detections/rules/soc_network_azure_firewall_threat_intel.yaml) (`T1071`)
- **Detection:** [Azure DDoS Protection Mitigation Triggered](../detections/rules/soc_network_ddos_attack_detected.yaml) (`T1498`)
- **Detection:** [Possible DNS Tunnelling](../detections/rules/soc_network_dns_tunnel.yaml) (`T1071.004, T1048`)
- **Detection:** [Azure Front Door Traffic From a Known Malicious Address](../detections/rules/soc_network_frontdoor_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [Azure Front Door Web Application Attack From One Address](../detections/rules/soc_network_frontdoor_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Azure Front Door WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_frontdoor_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [Web Reconnaissance or Path Probing Through Azure Front Door](../detections/rules/soc_network_frontdoor_web_scan.yaml) (`T1595.002, T1595.003`)
- **Detection:** [Linux User Created or Given Administrator Rights](../detections/rules/soc_network_linux_privileged_user.yaml) (`T1136.001, T1098.007`)
- **Detection:** [SSH Brute Force Followed by a Successful Logon](../detections/rules/soc_network_ssh_bruteforce_success.yaml) (`T1110.001, T1078`)
- **Detection:** [DNS Lookup of a Known Malicious Domain](../detections/rules/soc_network_ti_dns_domain.yaml) (`T1071.004`)
- **Detection:** [Device Connected to a Known Malicious Address](../detections/rules/soc_network_ti_endpoint_ip.yaml) (`T1071`)
- **Detection:** [Web Application Attack From One Address](../detections/rules/soc_network_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Application Gateway Traffic From a Known Malicious Address](../detections/rules/soc_network_waf_ti_ip.yaml) (`T1190, T1595.002`)
- **Detection:** [Application Gateway WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [Non-Browser Process Accessing Browser Credential Stores](../detections/rules/waterplum_browser_credential_access.yaml) (`T1555.003`)
- **Detection:** [Suspicious Node.js or Python Developer Runtime Spawning Obfuscated Shell](../detections/rules/waterplum_dev_node_python_c2_spawn.yaml) (`T1059.007, T1059.006`)
- **Detection:** [PHP Runtime Spawning Interactive Shell or Download Utility](../detections/rules/web_php_cgi_child_shell.yaml) (`T1190, T1059.004`)
- **Detection:** [Suspicious PHP Web Shell Script Dropped into Webroot](../detections/rules/web_php_suspicious_file_drop.yaml) (`T1505.003`)
- **Detection:** [High-Privilege Azure Role Assigned to a Service Principal at Broad Scope](../detections/rules/workload_azure_role_assigned.yaml) (`T1098.003`)
- **Detection:** [Service Principal With Several Signs of Compromise](../detections/rules/workload_compromise_score.yaml) (`T1078.004, T1110.001`)
- **Detection:** [Service Principal Blocked by Conditional Access From a New Address](../detections/rules/workload_conditional_access_blocked.yaml) (`T1078.004`)
- **Detection:** [Suspicious Credential Added to an Application or Service Principal](../detections/rules/workload_credential_added.yaml) (`T1098.001`)
- **Detection:** [Service Principal Credential Used From a New Network While Still in Use](../detections/rules/workload_credential_replay.yaml) (`T1078.004`)
- **Detection:** [Sign-In Attempt to a Disabled Service Principal](../detections/rules/workload_disabled_signin.yaml) (`T1078.004`)
- **Detection:** [Dormant or First-Seen Third-Party Service Principal Signed In](../detections/rules/workload_dormant_signin.yaml) (`T1078.004, T1199`)
- **Detection:** [Service Principal Denied by Many Microsoft Graph Endpoints](../detections/rules/workload_graph_permission_probing.yaml) (`T1526`)
- **Detection:** [Service Principal Made a New Kind of Privileged Change Through Microsoft Graph](../detections/rules/workload_graph_privileged_write.yaml) (`T1098.001, T1098.003`)
- **Detection:** [Service Principal Signed In With a New Credential From a New Network or Credential Type](../detections/rules/workload_new_credential_signin.yaml) (`T1098.001, T1078.004`)
- **Detection:** [Service Principal Used Microsoft Graph From a New Network](../detections/rules/workload_new_network_graph_activity.yaml) (`T1078.004, T1098.001, T1087.004, T1114.002`)
- **Detection:** [Workload Identity Accessed a Sensitive Resource for the First Time](../detections/rules/workload_new_resource_access.yaml) (`T1078.004, T1550.001`)
- **Detection:** [Suspicious Owner Added to an Application or Service Principal](../detections/rules/workload_owner_added.yaml) (`T1098`)
- **Detection:** [High-Privilege Permission or Entra Role Granted to a Service Principal](../detections/rules/workload_privileged_grant.yaml) (`T1098.003`)
- **Detection:** [Service Principal Signed In From a New Network or Country](../detections/rules/workload_rare_signin_location.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal or Rising Workload Identity Risk](../detections/rules/workload_risky_service_principal.yaml) (`T1078.004`)
- **Detection:** [Risky Service Principal Still Signing In](../detections/rules/workload_risky_signin_continues.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In From a New Address After Repeated Bad Credentials](../detections/rules/workload_secret_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Credential Spray Against Service Principals](../detections/rules/workload_secret_spray.yaml) (`T1110.003, T1110.004, T1078.004`)
- **Detection:** [Service Principal Sign-In Volume Far Above Its Baseline](../detections/rules/workload_signin_volume_spike.yaml) (`T1078.004`)
- **Detection:** [Service Principal Signed In With an Attack Tool or a New Scripting Client](../detections/rules/workload_suspicious_user_agent.yaml) (`T1078.004`)
- **Detection:** [Service Principal Activity From a Known Malicious Address](../detections/rules/workload_ti_activity.yaml) (`T1078.004`)
- **Detection:** [Service Principal Sign-In From a Known Malicious Address](../detections/rules/workload_ti_signin.yaml) (`T1078.004`)
- **Hunting:** [AI Threats Application Credential Change and Role Assignment by One Identity](../hunting/ai-threats/ai_hunt_app_credential_and_role_change.yaml) (`T1098.001, T1098.003`)
- **Hunting:** [AI Threats Bulk Key Vault Secret Reads Across Vaults](../hunting/ai-threats/ai_hunt_bulk_key_vault_reads.yaml) (`T1555.006`)
- **Hunting:** [AI Threats Local AI Agents With Risky Settings](../hunting/ai-threats/ai_hunt_local_agents_risky_settings.yaml) (`T1059`)
- **Hunting:** [AI Threats Commands Reading Several Kinds of Secret Files](../hunting/ai-threats/ai_hunt_multiple_secret_file_reads.yaml) (`T1552.001, T1552.004, T1003.008`)
- **Hunting:** [AI Threats One IP Address Signing In as Several Service Principals](../hunting/ai-threats/ai_hunt_spn_signins_shared_ip.yaml) (`T1078.004`)
- **Hunting:** [AI Threats Machine-Speed Web Request Bursts and ARTEX User Agents](../hunting/ai-threats/ai_hunt_web_request_bursts.yaml) (`T1595.002, T1595.003`)
- **Hunting:** [AI Threats Web Server Process Running Bursts of Shell Commands](../hunting/ai-threats/ai_hunt_web_server_shell_bursts.yaml) (`T1190, T1059, T1505.003`)
- **Hunting:** [AI Threats Script Files Written by Web or Database Server Processes](../hunting/ai-threats/ai_hunt_web_shell_file_writes.yaml) (`T1505.003`)
- **Hunting:** [Living off the Land BITSAdmin Transfer Activity](../hunting/lotl/lotl_hunt_bitsadmin_transfers.yaml) (`T1197, T1105`)
- **Hunting:** [Living off the Land Curl or Wget Payload Staging to Temp Paths](../hunting/lotl/lotl_hunt_curl_wget_suspicious_staging.yaml) (`T1105`)
- **Hunting:** [Living off the Land Mshta Remote or Inline Script Execution](../hunting/lotl/lotl_hunt_mshta_remote_execution.yaml) (`T1218.005`)
- **Hunting:** [Living off the Land Registry SAM and SYSTEM Hive Extraction](../hunting/lotl/lotl_hunt_reg_sam_system_save.yaml) (`T1003.002`)
- **Hunting:** [Living off the Land Remote Service Creation via SC.exe](../hunting/lotl/lotl_hunt_sc_remote_service_creation.yaml) (`T1543.003, T1021.002`)
- **Hunting:** [Living off the Land SSH or Plink Reverse and SOCKS Tunnelling](../hunting/lotl/lotl_hunt_ssh_remote_port_forward.yaml) (`T1572, T1021.004`)
- **Hunting:** [Living off the Land Windows Event Log Clearing](../hunting/lotl/lotl_hunt_wevtutil_log_clearing.yaml) (`T1685.005`)

#### `ISM-1504`: Multi-factor authentication to online services that handle sensitive data

- **Detection:** [High-Risk OAuth Permission Consent Granted in Microsoft Entra ID](../detections/rules/identity_ai_high_risk_oauth_consent.yaml) (`T1528, T1550.001`)
- **Detection:** [Credential Added to Microsoft Entra ID Application or Service Principal](../detections/rules/identity_ai_service_app_credential_add.yaml) (`T1098.001`)
- **Detection:** [Suspicious Exchange Online Inbox Forwarding or Hiding Rule Created](../detections/rules/phishing_inbox_forwarding_rule.yaml) (`T1114.003, T1566.002, T1564.008`)
- **Detection:** [High-Risk Cloud Sign-In Without Phishing-Resistant MFA](../detections/rules/phishing_signin_token_anomaly.yaml) (`T1078.004, T1528`)
- **Detection:** [Internal Account Sending Phishing or Malware](../detections/rules/soc_email_internal_phish.yaml) (`T1534`)
- **Detection:** [Mailbox Sending an Unusual Volume of External Email](../detections/rules/soc_email_outbound_burst.yaml) (`T1534`)
- **Detection:** [Phishing Link Click Followed by a Sign-In From a New Network](../detections/rules/soc_email_phish_click_new_network_signin.yaml) (`T1566.002, T1557, T1539`)
- **Detection:** [User Opened a Phishing or Malware Link](../detections/rules/soc_email_phish_url_click.yaml) (`T1204.001, T1566.002`)
- **Detection:** [Device Logon Brute Force Followed by Success](../detections/rules/soc_endpoint_logon_bruteforce_success.yaml) (`T1110.001`)
- **Detection:** [Remote Desktop Logon From a Public Address](../detections/rules/soc_endpoint_rdp_from_internet.yaml) (`T1133, T1021.001`)
- **Detection:** [Administrator Changed Another User's Authentication Methods, Password or Sessions](../detections/rules/soc_identity_admin_changed_user_auth.yaml) (`T1098, T1556.006`)
- **Detection:** [Admin Portal or Management Tool Sign-In Without Conditional Access Enforcement](../detections/rules/soc_identity_admin_portal_no_ca.yaml) (`T1078.004, T1556.009`)
- **Detection:** [Successful Sign-In From an Anonymising Network](../detections/rules/soc_identity_anonymous_ip_success.yaml) (`T1078.004, T1090.003`)
- **Detection:** [Tenant Authentication Methods, Security Defaults or External User Policy Changed](../detections/rules/soc_identity_auth_methods_policy_changed.yaml) (`T1556.006, T1484`)
- **Detection:** [Entra ID Brute Force Followed by a Successful Sign-In](../detections/rules/soc_identity_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Conditional Access Block Followed by Success From Another IP Address or Client](../detections/rules/soc_identity_ca_block_then_success.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Device Enrolment Client Used From an Unmanaged Device for Other Resources](../detections/rules/soc_identity_ca_bypass_client_ids.yaml) (`T1528, T1550.001, T1556.009`)
- **Detection:** [Conditional Access Changed by a New Administrator or From a New IP Address](../detections/rules/soc_identity_ca_change_new_actor_or_ip.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Changed or Deleted](../detections/rules/soc_identity_ca_policy_changed.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Disabled, Deleted or Switched to Report-Only](../detections/rules/soc_identity_ca_policy_disabled.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Weakened by New Exclusions or Removed Controls](../detections/rules/soc_identity_ca_policy_weakened.yaml) (`T1556.009`)
- **Detection:** [Device Code Sign-In From a New Network or Replayed From Another Network](../detections/rules/soc_identity_device_code_new_network_or_replay.yaml) (`T1528, T1550.001`)
- **Detection:** [Device Code Flow Sign-In](../detections/rules/soc_identity_device_code_signin.yaml) (`T1566.002, T1528`)
- **Detection:** [High-Risk or High-Signal User Risk Detected by Entra ID Protection](../detections/rules/soc_identity_high_risk_user.yaml) (`T1078.004, T1557, T1539`)
- **Detection:** [Successful Legacy Authentication Sign-In](../detections/rules/soc_identity_legacy_auth_success.yaml) (`T1078.004, T1110`)
- **Detection:** [Low and Slow Password Spray Across Interactive and Non-Interactive Sign-Ins](../detections/rules/soc_identity_low_slow_password_spray.yaml) (`T1110.003`)
- **Detection:** [Account Signed In From Three or More Countries in a Day](../detections/rules/soc_identity_many_countries.yaml) (`T1078.004`)
- **Detection:** [Strong Authentication Disabled or Removed for a User](../detections/rules/soc_identity_mfa_disabled_for_user.yaml) (`T1556.006`)
- **Detection:** [Repeated MFA Prompts Denied or Ignored](../detections/rules/soc_identity_mfa_fatigue.yaml) (`T1621`)
- **Detection:** [MFA Prompt Bombing Followed by an Approved Sign-In](../detections/rules/soc_identity_mfa_fatigue_success.yaml) (`T1621, T1078.004`)
- **Detection:** [MFA Method or Device Registered From a New Network or After a Risky Sign-In](../detections/rules/soc_identity_mfa_or_device_registered_new_network.yaml) (`T1556.006, T1098.005`)
- **Detection:** [Named Location or Trusted IP Range Added, Changed or Deleted](../detections/rules/soc_identity_named_location_changed.yaml) (`T1556.009`)
- **Detection:** [Password Spray Against Microsoft Entra ID](../detections/rules/soc_identity_password_spray.yaml) (`T1110.003`)
- **Detection:** [Privileged Account Sign-In Without Phishing-Resistant MFA](../detections/rules/soc_identity_privileged_no_phish_resistant_mfa.yaml) (`T1078.004`)
- **Detection:** [Report-Only Conditional Access Policy Would Have Blocked a Successful Sign-In](../detections/rules/soc_identity_report_only_would_block.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Credential Reset by an Administrator Followed by Sign-In From a New IP Address](../detections/rules/soc_identity_reset_then_new_ip_signin.yaml) (`T1098, T1078.004`)
- **Detection:** [Risky User Still Signing In Successfully](../detections/rules/soc_identity_risky_user_still_signing_in.yaml) (`T1078.004`)
- **Detection:** [Sign-In Session Used From Different Networks and Countries](../detections/rules/soc_identity_session_multiple_networks.yaml) (`T1539, T1550.004`)
- **Detection:** [Successful Sign-Ins With No Conditional Access Policy Applied](../detections/rules/soc_identity_signin_no_ca_applied.yaml) (`T1556.009, T1078.004`)
- **Detection:** [Successful Sign-In From Outside Expected Countries](../detections/rules/soc_identity_signin_outside_au_nz.yaml) (`T1078.004`)
- **Detection:** [Temporary Access Pass Created for a User](../detections/rules/soc_identity_temporary_access_pass.yaml) (`T1556.006`)
- **Detection:** [Session Token Theft or Adversary-in-the-Middle Risk Detected](../detections/rules/soc_identity_token_theft_risk.yaml) (`T1539, T1557`)
- **Detection:** [Unbound Tokens or Continuous Access Evaluation Failures for a User](../detections/rules/soc_identity_unbound_token_or_cae.yaml) (`T1528, T1550.001`)
- **Detection:** [Unmanaged Device Signed In to Sensitive Applications](../detections/rules/soc_identity_unmanaged_device_sensitive_app.yaml) (`T1078.004`)
- **Detection:** [SSH Brute Force Followed by a Successful Logon](../detections/rules/soc_network_ssh_bruteforce_success.yaml) (`T1110.001, T1078`)
- **Detection:** [Suspicious Credential Added to an Application or Service Principal](../detections/rules/workload_credential_added.yaml) (`T1098.001`)
- **Detection:** [Service Principal Signed In From a New Address After Repeated Bad Credentials](../detections/rules/workload_secret_bruteforce_success.yaml) (`T1110.001, T1078.004`)
- **Detection:** [Credential Spray Against Service Principals](../detections/rules/workload_secret_spray.yaml) (`T1110.003, T1110.004, T1078.004`)

#### `ISM-1511`: Backups performed and retained to meet business continuity needs

- **Detection:** [Volume Shadow Copy Deletion via Native Utilities](../detections/rules/lotl_vssadmin_shadow_delete.yaml) (`T1490`)
- **Detection:** [Azure Backup Security Settings Weakened or Policy Changed](../detections/rules/soc_azure_backup_config_changed.yaml) (`T1490`)
- **Detection:** [Azure Backup Protection Removed](../detections/rules/soc_azure_backup_deleted.yaml) (`T1490`)
- **Detection:** [Mass Deletion of Azure Resources](../detections/rules/soc_azure_mass_resource_deletion.yaml) (`T1485`)
- **Detection:** [Mass Deletion or Overwrite of Azure Storage Data](../detections/rules/soc_azure_storage_mass_deletion.yaml) (`T1485, T1486`)
- **Detection:** [Azure DevOps Repositories, Projects or Pipelines Deleted in Bulk](../detections/rules/soc_devops_bulk_deletion.yaml) (`T1485`)
- **Detection:** [VMware ESXi Virtual Machines Killed, Snapshots Removed or Host Hardening Disabled](../detections/rules/soc_endpoint_esxi_ransomware_commands.yaml) (`T1489, T1490, T1685`)
- **Detection:** [Ransom Note Written to Many Folders](../detections/rules/soc_endpoint_ransom_note.yaml) (`T1486`)
- **Detection:** [Ransomware: Many Files Renamed by One Process](../detections/rules/soc_endpoint_ransomware_mass_rename.yaml) (`T1486`)
- **Detection:** [System Recovery Disabled With Bcdedit or Wbadmin](../detections/rules/soc_endpoint_recovery_disabled.yaml) (`T1490`)
- **Detection:** [Security or Backup Service Stopped or Deleted](../detections/rules/soc_endpoint_security_service_stopped.yaml) (`T1685, T1489`)

#### `ISM-1623`: Central logging of PowerShell module, script block and transcription events

- **Detection:** [ClickFix OpenCode Campaign Installer Run From a Pasted Command](../detections/rules/ai_attack_clickfix_opencode_lure.yaml) (`T1204.004, T1059.001, T1105`)
- **Detection:** [ClickFix OpenCode Campaign Hidden Scheduled Task Persistence](../detections/rules/ai_attack_clickfix_opencode_task_persistence.yaml) (`T1053.005, T1059.001`)
- **Detection:** [Microsoft Defender Antivirus Exclusion Added via Command Line](../detections/rules/crypter_defender_exclusion_tampering.yaml) (`T1027, T1112`)
- **Detection:** [Encoded PowerShell Execution via Living off the Land](../detections/rules/lotl_encoded_powershell.yaml) (`T1059.001`)
- **Detection:** [Suspicious Scheduled Task Creation Invoking Script Engine](../detections/rules/lotl_schtasks_suspicious_persistence.yaml) (`T1053.005`)
- **Detection:** [ClickFix: Command Pasted Into the Run Dialog](../detections/rules/soc_endpoint_clickfix_paste.yaml) (`T1204.004, T1059.001`)
- **Detection:** [USN Change Journal or PowerShell History Deleted to Hide Activity](../detections/rules/soc_endpoint_forensic_trace_wiped.yaml) (`T1070, T1070.003, T1070.004`)
- **Detection:** [Office Application Started a Script Interpreter or Shell](../detections/rules/soc_endpoint_office_child_process.yaml) (`T1204.002, T1566.001`)
- **Detection:** [PowerShell Download and Execute in Memory](../detections/rules/soc_endpoint_powershell_download_cradle.yaml) (`T1059.001, T1105`)
- **Detection:** [Suspicious Node.js or Python Developer Runtime Spawning Obfuscated Shell](../detections/rules/waterplum_dev_node_python_c2_spawn.yaml) (`T1059.007, T1059.006`)

#### `ISM-1650`: Central logging of privileged account and security group management events

- **Detection:** [AI Agent Added a Credential to an Application](../detections/rules/agentid_agent_changes_credentials.yaml) (`T1098.001`)
- **Detection:** [Credential Added to an Agent Identity Blueprint](../detections/rules/agentid_blueprint_credential_added.yaml) (`T1098.001`)
- **Detection:** [Permission to Control AI Agent Identities Granted](../detections/rules/agentid_control_permission_granted.yaml) (`T1098.003`)
- **Detection:** [Credential Added to Microsoft Entra ID Application or Service Principal](../detections/rules/identity_ai_service_app_credential_add.yaml) (`T1098.001`)
- **Detection:** [AdminSDHolder or Domain Root Permissions Changed](../detections/rules/soc_ad_adminsdholder_acl_change.yaml) (`T1222, T1222.001, T1098`)
- **Detection:** [Kerberos Delegation Granted or Pre-Authentication Disabled on an Account](../detections/rules/soc_ad_delegation_or_preauth_change.yaml) (`T1098, T1558, T1134, T1134.001`)
- **Detection:** [Computer Account Created by an Unusual User or Renamed Without a Trailing Dollar Sign](../detections/rules/soc_ad_machine_account_abuse.yaml) (`T1136, T1136.002, T1078, T1078.002`)
- **Detection:** [Member Added to a Privileged Active Directory Group](../detections/rules/soc_ad_privileged_group_member_added.yaml) (`T1098`)
- **Detection:** [Shadow Credentials: Key Credential Written to an Account by Another Account](../detections/rules/soc_ad_shadow_credentials.yaml) (`T1556, T1098`)
- **Detection:** [SID History Added to an Active Directory Account](../detections/rules/soc_ad_sid_history_added.yaml) (`T1134, T1134.005`)
- **Detection:** [Cluster Administrator or Wildcard Role Bound in Kubernetes](../detections/rules/soc_azure_aks_cluster_admin_binding.yaml) (`T1098.006`)
- **Detection:** [Azure Custom Role Created or Updated With Dangerous Permissions](../detections/rules/soc_azure_custom_role_dangerous_actions.yaml) (`T1098.003`)
- **Detection:** [Credential Added to a Managed Identity](../detections/rules/soc_azure_federated_credential_added.yaml) (`T1098.001`)
- **Detection:** [Azure Lighthouse Cross-Tenant Delegation Created or Removed](../detections/rules/soc_azure_lighthouse_delegation.yaml) (`T1199, T1098.003`)
- **Detection:** [Privileged Role Assigned in Azure](../detections/rules/soc_azure_privileged_role_assignment.yaml) (`T1098.003`)
- **Detection:** [Virtual Machine Password or SSH Key Reset Through Azure](../detections/rules/soc_azure_vm_access_reset.yaml) (`T1098, T1098.004`)
- **Detection:** [Managed Identity Newly Attached to an Azure Compute Resource](../detections/rules/soc_azure_vm_managed_identity_attached.yaml) (`T1098, T1078.004`)
- **Detection:** [Azure DevOps Member Added to an Administrator Group](../detections/rules/soc_devops_admin_group_member_added.yaml) (`T1098`)
- **Detection:** [Azure DevOps Organisation Security Policy Changed](../detections/rules/soc_devops_org_policy_changed.yaml) (`T1556, T1685`)
- **Detection:** [Azure DevOps Service Connection Created, Shared or Opened by a New Account](../detections/rules/soc_devops_service_connection_new_actor.yaml) (`T1098.001, T1552`)
- **Detection:** [Account Added to the Local Administrators Group](../detections/rules/soc_endpoint_local_admin_added.yaml) (`T1098.007`)
- **Detection:** [SSH Authorised Keys File Changed](../detections/rules/soc_endpoint_ssh_authorized_keys.yaml) (`T1098.004`)
- **Detection:** [Administrator Changed Another User's Authentication Methods, Password or Sessions](../detections/rules/soc_identity_admin_changed_user_auth.yaml) (`T1098, T1556.006`)
- **Detection:** [Owner Added to an Application or Service Principal](../detections/rules/soc_identity_app_owner_added.yaml) (`T1098.003`)
- **Detection:** [Tenant Authentication Methods, Security Defaults or External User Policy Changed](../detections/rules/soc_identity_auth_methods_policy_changed.yaml) (`T1556.006, T1484`)
- **Detection:** [Break-Glass Account Used](../detections/rules/soc_identity_break_glass_signin.yaml) (`T1078.004`)
- **Detection:** [Many Devices Registered by One Account](../detections/rules/soc_identity_bulk_device_registration.yaml) (`T1098.005`)
- **Detection:** [Bulk Guest User Invitations](../detections/rules/soc_identity_bulk_guest_invites.yaml) (`T1136.003`)
- **Detection:** [Bulk Password Resets by One Administrator](../detections/rules/soc_identity_bulk_password_reset.yaml) (`T1531, T1098`)
- **Detection:** [Bulk Deletion or Disabling of Entra ID Users, Groups, Roles or Applications](../detections/rules/soc_identity_bulk_user_deletion.yaml) (`T1531`)
- **Detection:** [Conditional Access Changed by a New Administrator or From a New IP Address](../detections/rules/soc_identity_ca_change_new_actor_or_ip.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Changed or Deleted](../detections/rules/soc_identity_ca_policy_changed.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Disabled, Deleted or Switched to Report-Only](../detections/rules/soc_identity_ca_policy_disabled.yaml) (`T1556.009`)
- **Detection:** [Conditional Access Policy Weakened by New Exclusions or Removed Controls](../detections/rules/soc_identity_ca_policy_weakened.yaml) (`T1556.009`)
- **Detection:** [Cross-Tenant Access, Synchronisation or Multitenant Organisation Trust Changed](../detections/rules/soc_identity_cross_tenant_access_changed.yaml) (`T1484.002, T1199, T1556`)
- **Detection:** [Domain Federation or Authentication Settings Changed](../detections/rules/soc_identity_domain_federation_changed.yaml) (`T1484.002`)
- **Detection:** [Global Administrator Elevated Access to All Azure Subscriptions](../detections/rules/soc_identity_elevated_access_azure.yaml) (`T1098.003`)
- **Detection:** [Guest User Granted a Role, Group Membership or Ownership](../detections/rules/soc_identity_guest_granted_privilege.yaml) (`T1098.003, T1098`)
- **Detection:** [High-Privilege Application Permission Granted](../detections/rules/soc_identity_high_privilege_app_role.yaml) (`T1098.003`)
- **Detection:** [Strong Authentication Disabled or Removed for a User](../detections/rules/soc_identity_mfa_disabled_for_user.yaml) (`T1556.006`)
- **Detection:** [Named Location or Trusted IP Range Added, Changed or Deleted](../detections/rules/soc_identity_named_location_changed.yaml) (`T1556.009`)
- **Detection:** [PIM Role Activation Outside Business Hours or From a New IP Address](../detections/rules/soc_identity_pim_activation_unusual.yaml) (`T1078.004, T1098.003`)
- **Detection:** [Permanent Privileged Role Assignment in PIM](../detections/rules/soc_identity_pim_permanent_assignment.yaml) (`T1098.003`)
- **Detection:** [PIM Role Settings Changed](../detections/rules/soc_identity_pim_role_settings_changed.yaml) (`T1484, T1098.003`)
- **Detection:** [Privileged Entra ID Role Assigned Outside PIM](../detections/rules/soc_identity_privileged_role_outside_pim.yaml) (`T1098.003`)
- **Detection:** [Credential Reset by an Administrator Followed by Sign-In From a New IP Address](../detections/rules/soc_identity_reset_then_new_ip_signin.yaml) (`T1098, T1078.004`)
- **Detection:** [Directory Synchronisation Account Signed In From a New IP Address or Application](../detections/rules/soc_identity_sync_account_unusual_signin.yaml) (`T1078.004`)
- **Detection:** [Source Anchor Changed Outside Directory Sync, Hard Match Blocked or Sync Takeover Protection Changed](../detections/rules/soc_identity_syncjacking_source_anchor.yaml) (`T1078.004, T1098, T1556.007, T1484`)
- **Detection:** [Temporary Access Pass Created for a User](../detections/rules/soc_identity_temporary_access_pass.yaml) (`T1556.006`)
- **Detection:** [Intune Approval Policy, Administrator Role or Security Policy Changed](../detections/rules/soc_m365_intune_guardrail_removed.yaml) (`T1484, T1098`)
- **Detection:** [Full Access or Send As Granted on a Mailbox](../detections/rules/soc_m365_mailbox_delegation.yaml) (`T1098.002, T1114.002`)
- **Detection:** [SharePoint Site Collection Administrator Added](../detections/rules/soc_m365_site_admin_added.yaml) (`T1098.003`)
- **Detection:** [Linux User Created or Given Administrator Rights](../detections/rules/soc_network_linux_privileged_user.yaml) (`T1136.001, T1098.007`)
- **Detection:** [High-Privilege Azure Role Assigned to a Service Principal at Broad Scope](../detections/rules/workload_azure_role_assigned.yaml) (`T1098.003`)
- **Detection:** [Suspicious Credential Added to an Application or Service Principal](../detections/rules/workload_credential_added.yaml) (`T1098.001`)
- **Detection:** [Sign-In Attempt to a Disabled Service Principal](../detections/rules/workload_disabled_signin.yaml) (`T1078.004`)
- **Detection:** [Service Principal Denied by Many Microsoft Graph Endpoints](../detections/rules/workload_graph_permission_probing.yaml) (`T1526`)
- **Detection:** [Service Principal Made a New Kind of Privileged Change Through Microsoft Graph](../detections/rules/workload_graph_privileged_write.yaml) (`T1098.001, T1098.003`)
- **Detection:** [Suspicious Owner Added to an Application or Service Principal](../detections/rules/workload_owner_added.yaml) (`T1098`)
- **Detection:** [High-Privilege Permission or Entra Role Granted to a Service Principal](../detections/rules/workload_privileged_grant.yaml) (`T1098.003`)
- **Hunting:** [AI Threats Application Credential Change and Role Assignment by One Identity](../hunting/ai-threats/ai_hunt_app_credential_and_role_change.yaml) (`T1098.001, T1098.003`)

#### `ISM-1683`: Central logging of multi-factor authentication events

- **Detection:** [Administrator Changed Another User's Authentication Methods, Password or Sessions](../detections/rules/soc_identity_admin_changed_user_auth.yaml) (`T1098, T1556.006`)
- **Detection:** [Repeated MFA Prompts Denied or Ignored](../detections/rules/soc_identity_mfa_fatigue.yaml) (`T1621`)
- **Detection:** [MFA Prompt Bombing Followed by an Approved Sign-In](../detections/rules/soc_identity_mfa_fatigue_success.yaml) (`T1621, T1078.004`)
- **Detection:** [MFA Method or Device Registered From a New Network or After a Risky Sign-In](../detections/rules/soc_identity_mfa_or_device_registered_new_network.yaml) (`T1556.006, T1098.005`)
- **Detection:** [Privileged Account Sign-In Without Phishing-Resistant MFA](../detections/rules/soc_identity_privileged_no_phish_resistant_mfa.yaml) (`T1078.004`)

#### `ISM-2185`: Rapid mitigation and remediation of exploited vulnerabilities in exposed assets

- **Detection:** [Vite Dev Server Node Process Touched AI Agent or Cloud Credential Files](../detections/rules/ai_attack_vite_credential_access.yaml) (`T1552.001, T1552.004`)
- **Detection:** [Vite Dev Server CVE-2026-140097 Exploitation Attempt in Web Logs](../detections/rules/ai_attack_vite_cve_2026_140097_probes.yaml) (`T1190, T1059.007`)
- **Detection:** [Vite Dev Server Started on a Network Interface](../detections/rules/ai_attack_vite_exposed_dev_server.yaml) (`T1190`)
- **Detection:** [Vite Dev Server Node Process Connected to an Unexpected Public Address](../detections/rules/ai_attack_vite_public_network.yaml) (`T1071.001, T1041`)
- **Detection:** [Vite Dev Server Node Process Started a Shell or Download Tool](../detections/rules/ai_attack_vite_shell_spawned.yaml) (`T1059.001, T1059.003, T1059.004, T1059.007`)
- **Detection:** [Machine-Speed WAF Probing Across Several Attack Categories From One Address](../detections/rules/ai_attack_waf_multi_category_probing.yaml) (`T1595.002, T1190`)
- **Detection:** [Autonomous AI Pentest Framework User Agent or Canary Probe Path in Web Logs](../detections/rules/ai_attack_web_agentic_user_agents.yaml) (`T1595.002, T1595.003, T1190`)
- **Detection:** [Automated API Schema, Source Map and Configuration File Harvesting From One Address](../detections/rules/ai_attack_web_api_recon_harvesting.yaml) (`T1595.002, T1595.003, T1083`)
- **Detection:** [Web Server Process Spawning Command Shell (Web Shell Follow-On)](../detections/rules/edge_citrix_webshell_followup.yaml) (`T1190, T1505.003`)
- **Detection:** [App Service Deployment Console or Web Shell Path Used From an Unexpected Address](../detections/rules/soc_azure_app_service_kudu_or_webshell.yaml) (`T1505.003, T1651`)
- **Detection:** [Azure WAF Policy or Front Door Configuration Changed or Deleted](../detections/rules/soc_azure_waf_or_frontdoor_changed.yaml) (`T1686.001`)
- **Detection:** [Azure Firewall Intrusion Detection High-Severity Match](../detections/rules/soc_network_azure_firewall_idps.yaml) (`T1190, T1071`)
- **Detection:** [Azure Front Door Web Application Attack From One Address](../detections/rules/soc_network_frontdoor_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Azure Front Door WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_frontdoor_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [Web Application Attack From One Address](../detections/rules/soc_network_waf_attack_burst.yaml) (`T1190, T1595.002`)
- **Detection:** [Application Gateway WAF Matched Critical Exploit Without Blocking](../detections/rules/soc_network_waf_unblocked_exploit.yaml) (`T1190`)
- **Detection:** [PHP Runtime Spawning Interactive Shell or Download Utility](../detections/rules/web_php_cgi_child_shell.yaml) (`T1190, T1059.004`)
- **Detection:** [Suspicious PHP Web Shell Script Dropped into Webroot](../detections/rules/web_php_suspicious_file_drop.yaml) (`T1505.003`)
- **Hunting:** [AI Threats Machine-Speed Web Request Bursts and ARTEX User Agents](../hunting/ai-threats/ai_hunt_web_request_bursts.yaml) (`T1595.002, T1595.003`)
- **Hunting:** [AI Threats Web Server Process Running Bursts of Shell Commands](../hunting/ai-threats/ai_hunt_web_server_shell_bursts.yaml) (`T1190, T1059, T1505.003`)
- **Hunting:** [AI Threats Script Files Written by Web or Database Server Processes](../hunting/ai-threats/ai_hunt_web_shell_file_writes.yaml) (`T1505.003`)
- **Hunting:** [Living off the Land SSH or Plink Reverse and SOCKS Tunnelling](../hunting/lotl/lotl_hunt_ssh_remote_port_forward.yaml) (`T1572, T1021.004`)

## Advisory coverage matrix

| Advisory | Date | ATT&CK Techniques | ISM Controls | Linked Queries |
| --- | --- | --- | --- | ---: |
| [Vulnerabilities are moving quickly, so patch, protect, prevent](https://www.cyber.gov.au/alert/vulnerabilities-are-moving-quickly-so-patch-protect-prevent) | 2026-11-17 | `T1190, T1078.004, T1505.003` | `ISM-2185, ISM-0580, ISM-1405` | 3 |
| [Critical vulnerabilities in Fortinet products](https://www.cyber.gov.au/alert/critical-vulnerabilities-in-fortinet-products) | 2026-10-23 | `T1190, T1133, T1110, T1021.002` | `ISM-2185, ISM-0580, ISM-1405` | 0 |
| [Critical vulnerabilities in PHP](https://www.cyber.gov.au/alert/critical-vulnerabilities-in-php) | 2026-10-21 | `T1190, T1059.004, T1505.003` | `ISM-2185, ISM-0580, ISM-1405` | 2 |
| [Chinese government-linked cyber threat actors combine automated and hands-on hacking tools to steal sensitive data](https://www.cyber.gov.au/advisory/chinese-government-linked-cyber-threat-actors-combine-automated-and-hands-on-hacking-tools-to-steal-sensitive-data) | 2026-10-09 | `T1190, T1059.001, T1003.001, T1560.001, T1041` | `ISM-0580, ISM-2185, ISM-1405` | 2 |
| [Critical vulnerabilities in Citrix NetScaler ADC and Citrix NetScaler Gateway products](https://www.cyber.gov.au/alert/critical-vulnerabilities-in-citrix-netscaler-adc-and-citrix-netscaler-gateway-products) | 2026-10-01 | `T1190, T1505.003, T1133, T1078` | `ISM-2185, ISM-0580, ISM-1405` | 1 |
| [Protect your organisations' AI services](https://www.cyber.gov.au/advisory/protect-your-organisations-ai-services) | 2026-09-25 | `T1098.001, T1528, T1550.001` | `ISM-0580, ISM-1405, ISM-1504, ISM-1650` | 2 |
| [North Korean WaterPlum (Contagious Interview) cyber actor group targeting IT professionals](https://www.cyber.gov.au/advisory/north-korean-waterplum-commonly-referred-to-as-contagious-interview-cyber-actor-group-targeting-it-professionals) | 2026-09-22 | `T1059.007, T1059.006, T1555.003` | `ISM-0580, ISM-0843, ISM-1405` | 2 |
| [Digital camouflage: crypters make malware undetectable](https://www.cyber.gov.au/advisory/digital-camouflage-crypters-make-malware-undetectable) | 2026-09-08 | `T1027, T1112, T1490` | `ISM-0580, ISM-0843, ISM-1405` | 2 |
| [Russian state-supported cyber actors conduct phishing campaign targeting users of Zimbra Collaboration Suite](https://www.cyber.gov.au/advisory/russian-state-supported-cyber-actors-conduct-phishing-campaign-targeting-users-of-zimbra-collaboration-suite) | 2026-09-08 | `T1566.002, T1114.003, T1078.004` | `ISM-0580, ISM-1405, ISM-1504, ISM-1228` | 2 |
| [Identifying and Mitigating Living off the Land Techniques](https://www.cyber.gov.au/advisory/identifying-and-mitigating-living-off-the-land-techniques) | 2024-02-07 | `T1059.001, T1059.003, T1003.003, T1021.002, T1047, T1053.005, T1078, T1087.002, T1090, T1105` | `ISM-0580, ISM-0843, ISM-1405, ISM-1623, ISM-1228` | 13 |

## MITRE ATT&CK technique breakdown

| Technique ID | Technique Name | Tactics | Covering Rules / Queries |
| --- | --- | --- | ---: |
| `T1003` | OS Credential Dumping | credential-access | 5 |
| `T1003.001` | LSASS Memory | credential-access | 3 |
| `T1003.002` | Security Account Manager | credential-access | 2 |
| `T1003.003` | NTDS | credential-access | 2 |
| `T1003.004` | LSA Secrets | credential-access | 1 |
| `T1003.006` | DCSync | credential-access | 2 |
| `T1003.008` | /etc/passwd and /etc/shadow | credential-access | 2 |
| `T1005` | Data from Local System | collection | 2 |
| `T1018` | Remote System Discovery | discovery | 1 |
| `T1021` | Remote Services | lateral-movement | 2 |
| `T1021.001` | Remote Desktop Protocol | lateral-movement | 2 |
| `T1021.002` | SMB/Windows Admin Shares | lateral-movement | 4 |
| `T1021.004` | SSH | lateral-movement | 1 |
| `T1021.006` | Windows Remote Management | lateral-movement | 3 |
| `T1021.008` | Direct Cloud VM Connections | lateral-movement | 1 |
| `T1027` | Obfuscated Files or Information | stealth | 1 |
| `T1033` | System Owner/User Discovery | discovery | 2 |
| `T1036` | Masquerading | stealth | 1 |
| `T1036.005` | Match Legitimate Resource Name or Location | stealth | 1 |
| `T1041` | Exfiltration Over C2 Channel | exfiltration | 1 |
| `T1046` | Network Service Discovery | discovery | 4 |
| `T1047` | Windows Management Instrumentation | execution | 2 |
| `T1048` | Exfiltration Over Alternative Protocol | exfiltration | 2 |
| `T1053` | Scheduled Task/Job | execution, persistence, privilege-escalation | 2 |
| `T1053.003` | Cron | execution, persistence, privilege-escalation | 1 |
| `T1053.005` | Scheduled Task | execution, persistence, privilege-escalation | 3 |
| `T1056.002` | GUI Input Capture | collection, credential-access | 1 |
| `T1059` | Command and Scripting Interpreter | execution | 7 |
| `T1059.001` | PowerShell | execution | 10 |
| `T1059.002` | AppleScript | execution | 1 |
| `T1059.003` | Windows Command Shell | execution | 2 |
| `T1059.004` | Unix Shell | execution | 7 |
| `T1059.006` | Python | execution | 5 |
| `T1059.007` | JavaScript | execution | 5 |
| `T1068` | Exploitation for Privilege Escalation | privilege-escalation | 2 |
| `T1069.002` | Domain Groups | discovery | 1 |
| `T1069.003` | Cloud Groups | discovery | 2 |
| `T1070` | Indicator Removal | stealth | 1 |
| `T1070.003` | Clear Command History | stealth | 1 |
| `T1070.004` | File Deletion | stealth | 1 |
| `T1071` | Application Layer Protocol | command-and-control | 4 |
| `T1071.001` | Web Protocols | command-and-control | 4 |
| `T1071.004` | DNS | command-and-control | 2 |
| `T1072` | Software Deployment Tools | execution, lateral-movement | 4 |
| `T1078` | Valid Accounts | initial-access, persistence, privilege-escalation, stealth | 3 |
| `T1078.002` | Domain Accounts | initial-access, persistence, privilege-escalation, stealth | 1 |
| `T1078.004` | Cloud Accounts | initial-access, persistence, privilege-escalation, stealth | 50 |
| `T1080` | Taint Shared Content | lateral-movement | 1 |
| `T1082` | System Information Discovery | discovery | 1 |
| `T1083` | File and Directory Discovery | discovery | 1 |
| `T1087` | Account Discovery | discovery | 2 |
| `T1087.002` | Domain Account | discovery | 1 |
| `T1087.004` | Cloud Account | discovery | 3 |
| `T1090` | Proxy | command-and-control | 1 |
| `T1090.001` | Internal Proxy | command-and-control | 1 |
| `T1090.003` | Multi-hop Proxy | command-and-control | 1 |
| `T1098` | Account Manipulation | persistence, privilege-escalation | 15 |
| `T1098.001` | Additional Cloud Credentials | persistence, privilege-escalation | 13 |
| `T1098.002` | Additional Email Delegate Permissions | persistence, privilege-escalation | 1 |
| `T1098.003` | Additional Cloud Roles | persistence, privilege-escalation | 18 |
| `T1098.004` | SSH Authorized Keys | persistence, privilege-escalation | 2 |
| `T1098.005` | Device Registration | persistence, privilege-escalation | 2 |
| `T1098.006` | Additional Container Cluster Roles | persistence, privilege-escalation | 1 |
| `T1098.007` | Additional Local or Domain Groups | persistence, privilege-escalation | 2 |
| `T1105` | Ingress Tool Transfer | command-and-control | 8 |
| `T1110` | Brute Force | credential-access | 2 |
| `T1110.001` | Password Guessing | credential-access | 5 |
| `T1110.003` | Password Spraying | credential-access | 4 |
| `T1110.004` | Credential Stuffing | credential-access | 2 |
| `T1112` | Modify Registry | defense-impairment, persistence | 5 |
| `T1114.002` | Remote Email Collection | collection | 6 |
| `T1114.003` | Email Forwarding Rule | collection | 2 |
| `T1119` | Automated Collection | collection | 1 |
| `T1133` | External Remote Services | initial-access, persistence | 2 |
| `T1134` | Access Token Manipulation | privilege-escalation, stealth | 2 |
| `T1134.001` | Token Impersonation/Theft | privilege-escalation, stealth | 1 |
| `T1134.005` | SID-History Injection | privilege-escalation, stealth | 1 |
| `T1136` | Create Account | persistence | 1 |
| `T1136.001` | Local Account | persistence | 1 |
| `T1136.002` | Domain Account | persistence | 1 |
| `T1136.003` | Cloud Account | persistence | 1 |
| `T1176` | Software Extensions | persistence | 1 |
| `T1176.001` | Browser Extensions | persistence | 1 |
| `T1190` | Exploit Public-Facing Application | initial-access | 16 |
| `T1195.002` | Compromise Software Supply Chain | initial-access | 3 |
| `T1197` | BITS Jobs | execution, persistence, stealth | 1 |
| `T1199` | Trusted Relationship | initial-access | 4 |
| `T1204` | User Execution | execution | 4 |
| `T1204.001` | Malicious Link | execution | 1 |
| `T1204.002` | Malicious File | execution | 4 |
| `T1204.004` | Malicious Copy and Paste | execution | 2 |
| `T1213` | Data from Information Repositories | collection | 2 |
| `T1213.002` | Sharepoint | collection | 2 |
| `T1218` | System Binary Proxy Execution | stealth | 1 |
| `T1218.005` | Mshta | stealth | 2 |
| `T1218.010` | Regsvr32 | stealth | 1 |
| `T1218.011` | Rundll32 | stealth | 1 |
| `T1219` | Remote Access Tools | command-and-control | 4 |
| `T1222` | File and Directory Permissions Modification | defense-impairment | 1 |
| `T1222.001` | Windows Permissions | defense-impairment | 1 |
| `T1482` | Domain Trust Discovery | discovery | 1 |
| `T1484` | Domain or Tenant Policy Modification | defense-impairment, privilege-escalation | 5 |
| `T1484.001` | Group Policy Modification | defense-impairment, privilege-escalation | 1 |
| `T1484.002` | Trust Modification | defense-impairment, privilege-escalation | 3 |
| `T1485` | Data Destruction | impact | 8 |
| `T1486` | Data Encrypted for Impact | impact | 4 |
| `T1489` | Service Stop | impact | 3 |
| `T1490` | Inhibit System Recovery | impact | 5 |
| `T1496.001` | Compute Hijacking | impact | 2 |
| `T1498` | Network Denial of Service | impact | 1 |
| `T1505.003` | Web Shell | persistence | 5 |
| `T1525` | Implant Internal Image | persistence | 1 |
| `T1526` | Cloud Service Discovery | discovery | 3 |
| `T1528` | Steal Application Access Token | credential-access | 8 |
| `T1530` | Data from Cloud Storage | collection | 10 |
| `T1531` | Account Access Removal | impact | 2 |
| `T1534` | Internal Spearphishing | lateral-movement | 3 |
| `T1537` | Transfer Data to Cloud Account | exfiltration | 3 |
| `T1539` | Steal Web Session Cookie | credential-access | 7 |
| `T1543` | Create or Modify System Process | persistence, privilege-escalation | 1 |
| `T1543.001` | Launch Agent | persistence, privilege-escalation | 1 |
| `T1543.002` | Systemd Service | persistence, privilege-escalation | 1 |
| `T1543.003` | Windows Service | persistence, privilege-escalation | 2 |
| `T1546` | Event Triggered Execution | persistence, privilege-escalation | 1 |
| `T1546.003` | Windows Management Instrumentation Event Subscription | persistence, privilege-escalation | 1 |
| `T1546.008` | Accessibility Features | persistence, privilege-escalation | 1 |
| `T1546.012` | Image File Execution Options Injection | persistence, privilege-escalation | 1 |
| `T1547` | Boot or Logon Autostart Execution | persistence, privilege-escalation | 2 |
| `T1547.001` | Registry Run Keys / Startup Folder | persistence, privilege-escalation | 2 |
| `T1548.002` | Bypass User Account Control | privilege-escalation | 1 |
| `T1550.001` | Application Access Token | lateral-movement | 6 |
| `T1550.004` | Web Session Cookie | lateral-movement | 1 |
| `T1552` | Unsecured Credentials | credential-access | 6 |
| `T1552.001` | Credentials In Files | credential-access | 4 |
| `T1552.004` | Private Keys | credential-access | 3 |
| `T1552.005` | Cloud Instance Metadata API | credential-access | 1 |
| `T1552.007` | Container API | credential-access | 2 |
| `T1555` | Credentials from Password Stores | credential-access | 1 |
| `T1555.003` | Credentials from Web Browsers | credential-access | 2 |
| `T1555.006` | Cloud Secrets Management Stores | credential-access | 7 |
| `T1556` | Modify Authentication Process | credential-access, defense-impairment, persistence | 3 |
| `T1556.006` | Multi-Factor Authentication | credential-access, defense-impairment, persistence | 5 |
| `T1556.007` | Hybrid Identity | credential-access, defense-impairment, persistence | 1 |
| `T1556.009` | Conditional Access Policies | credential-access, defense-impairment, persistence | 10 |
| `T1557` | Adversary-in-the-Middle | collection, credential-access | 3 |
| `T1558` | Steal or Forge Kerberos Tickets | credential-access | 5 |
| `T1558.003` | Kerberoasting | credential-access | 1 |
| `T1558.004` | AS-REP Roasting | credential-access | 1 |
| `T1559` | Inter-Process Communication | execution | 1 |
| `T1560.001` | Archive via Utility | collection | 1 |
| `T1561` | Disk Wipe | impact | 1 |
| `T1564.008` | Email Hiding Rules | stealth | 2 |
| `T1566` | Phishing | initial-access | 4 |
| `T1566.001` | Spearphishing Attachment | initial-access | 3 |
| `T1566.002` | Spearphishing Link | initial-access | 6 |
| `T1566.003` | Spearphishing via Service | initial-access | 3 |
| `T1566.004` | Spearphishing Voice | initial-access | 1 |
| `T1567` | Exfiltration Over Web Service | exfiltration | 5 |
| `T1567.002` | Exfiltration to Cloud Storage | exfiltration | 1 |
| `T1569` | System Services | execution | 1 |
| `T1569.002` | Service Execution | execution | 2 |
| `T1570` | Lateral Tool Transfer | lateral-movement | 1 |
| `T1572` | Protocol Tunneling | command-and-control | 2 |
| `T1578.001` | Create Snapshot | defense-impairment | 1 |
| `T1578.002` | Create Cloud Instance | defense-impairment | 1 |
| `T1578.005` | Modify Cloud Compute Configurations | defense-impairment | 1 |
| `T1580` | Cloud Infrastructure Discovery | discovery | 1 |
| `T1595.002` | Vulnerability Scanning | reconnaissance | 9 |
| `T1595.003` | Wordlist Scanning | reconnaissance | 4 |
| `T1606` | Forge Web Credentials | credential-access | 1 |
| `T1606.002` | SAML Tokens | credential-access | 1 |
| `T1609` | Container Administration Command | execution | 3 |
| `T1610` | Deploy Container | execution | 2 |
| `T1611` | Escape to Host | privilege-escalation | 1 |
| `T1613` | Container and Resource Discovery | discovery | 1 |
| `T1621` | Multi-Factor Authentication Request Generation | credential-access | 2 |
| `T1649` | Steal or Forge Authentication Certificates | credential-access | 3 |
| `T1651` | Cloud Administration Command | execution | 8 |
| `T1666` | Modify Cloud Resource Hierarchy | defense-impairment | 1 |
| `T1667` | Email Bombing | impact | 1 |
| `T1684.001` | Impersonation | stealth | 2 |
| `T1684.002` | Email Spoofing | stealth | 1 |
| `T1685` | Disable or Modify Tools | defense-impairment | 26 |
| `T1685.001` | Disable or Modify Windows Event Log | defense-impairment | 2 |
| `T1685.002` | Disable or Modify Cloud Log | defense-impairment | 10 |
| `T1685.005` | Clear Windows Event Logs | defense-impairment | 3 |
| `T1686.001` | Cloud Firewall | defense-impairment | 7 |
| `T1686.003` | Windows Host Firewall | defense-impairment | 1 |
