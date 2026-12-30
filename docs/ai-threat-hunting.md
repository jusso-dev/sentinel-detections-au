# Finding AI threats: Microsoft's advice, KQL queries and triage guide

This guide collects Microsoft's published advice on attacks run by AI agents, and explains how to use the eight hunting queries in [`hunting/ai-threats/`](../hunting/ai-threats/).

> The queries compile against Microsoft's documented table schemas. None has run in a live tenant yet, so check the thresholds against your own data first.

## The threat in brief

Microsoft calls tools like ARTEX [agentic offensive frameworks (AOFs)](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/). They [don't introduce new attack techniques](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/). They run familiar tools such as `nmap`, `curl`, `wget`, `netcat`, `sqlmap` and `nuclei` at machine speed.

Attackers can easily change IP addresses and the default user agents (`artex-enrich/*` and `norma/*`), so hunt on behaviour:

- fast bursts of distinct requests, and rapid retries
- quick moves from reconnaissance to web shell to credential theft
- abuse of applications and service principals

## Hunting queries

Set a time range before you run a query. Only query 7 sets its own.

Queries 1 to 7 count events in fixed clock blocks, as Microsoft's versions do. A burst that crosses a boundary, such as 10:14 to 10:16 in a 15-minute block, is split and can fall below the threshold. Lower the threshold or widen the block if you need to rule something out.

| # | Query | Run it in | Needs | Common false positives |
|---:|---|---|---|---|
| 1 | [Web server processes running bursts of shell commands](../hunting/ai-threats/ai_hunt_web_server_shell_bursts.yaml) | Defender XDR | Defender for Endpoint on web servers | Build and deployment servers running shells under Java or Node.js |
| 2 | [Script files written by web or database processes](../hunting/ai-threats/ai_hunt_web_shell_file_writes.yaml) | Defender XDR | Defender for Endpoint on web servers | CMS and application updates |
| 3 | [Commands reading several kinds of secret files](../hunting/ai-threats/ai_hunt_multiple_secret_file_reads.yaml) | Defender XDR | Defender for Endpoint | Admin scripts, backups and configuration management agents |
| 4 | [One IP address signing in as several service principals](../hunting/ai-threats/ai_hunt_spn_signins_shared_ip.yaml) | Defender XDR | [Microsoft Entra ID P2](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table) | SaaS and monitoring apps on shared egress IP addresses |
| 5 | [Machine-speed web request bursts and ARTEX user agents](../hunting/ai-threats/ai_hunt_web_request_bursts.yaml) | Microsoft Sentinel | IIS, App Service or Application Gateway logs | Automation using `curl`, `Wget`, Python or headless Chromium |
| 6 | [Application credential change and role assignment by one identity](../hunting/ai-threats/ai_hunt_app_credential_and_role_change.yaml) | Microsoft Sentinel | Microsoft Entra audit logs | Automated credential rotation |
| 7 | [Bulk Key Vault secret reads across vaults](../hunting/ai-threats/ai_hunt_bulk_key_vault_reads.yaml) | Defender XDR | [Defender for Key Vault](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudkeyvaultevents-table) (table in preview) | Secrets synchronisation and backup services |
| 8 | [Local AI agents with risky settings](../hunting/ai-threats/ai_hunt_local_agents_risky_settings.yaml) | Defender XDR | [Defender for Endpoint Plan 2](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents) | Approved developer or test devices |

Queries 1 to 6 come from Microsoft's [ARTEX guide for defenders](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), and query 7 from its [Storm-0940 post](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/). Query 8 builds on Microsoft's [local AI agent guide](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents) and checks settings, not attacks.

This pack changes three of Microsoft's queries:

- **Query 2** counts files by folder and name, so the same filename in three folders counts as three files.
- **Query 3** also matches Windows paths that use backslashes, and keeps accounts from different domains apart.
- **Query 5** counts Application Gateway paths [before any URL rewrite](https://learn.microsoft.com/en-us/azure/application-gateway/rewrite-url-portal).

**Windows gap in queries 1 and 2:** the process lists match IIS, SQL Server and PHP on Windows, but not names such as `java.exe`, `node.exe`, `httpd.exe`, `nginx.exe` or `mysqld.exe`. Add those if you run them.

## Analytics rules

The experimental `ai_attack_*` rules turn the same behaviours into scheduled alerts: AI penetration testing frameworks running or leaving files on an endpoint, offensive containers, coding agents starting offensive tools, offensive MCP servers and machine-speed MCP tool use, agentic user agents and API reconnaissance at the web tier, WAF probing across many attack categories, the ClickFix lure that installs the OpenCode agent, and exploitation of the Vite development server (CVE-2026-140097). Each rule's description names the hunting query it follows up. Run the hunts first to see what is normal in your environment.

## What to look at first

Prioritise these behaviours:

- **Scanning, then exploitation:** many distinct paths and 4xx errors, followed quickly by exploitation and credential access.
- **Web servers starting tools:** bursts of shells, `curl`, `wget`, `netcat` or `certutil`, or short-lived web shells with incrementing names.
- **Unusual outbound traffic:** `curl` or `netcat` from a server to webhook or file-sharing services with changing URLs, such as `webhook.site`.
- **A guessed or stolen secret that works:** [error 7000215 or 7000222](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) (invalid or expired secret), then a successful sign-in from the same IP address. Microsoft says to [investigate this right away](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).
- **Fast privilege changes:** an application adds credentials and assigns a privileged role within an hour.
- **Broad secret or token access:** bulk Key Vault reads, or [one application requesting tokens](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/) for Azure Resource Manager, Key Vault, Storage and Graph in a short window.
- **Agent leftovers on a host:** `zz#####` names, `probe` or `beacon` labels, and scripts revised repeatedly. Microsoft says these [don't prove an agent was involved](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) on their own.

Don't alert on a tool's default user agent alone, because legitimate automation uses the same ones.

If an application or service principal is compromised, follow Microsoft DART's [containment and recovery guidance](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026). It warns that the steps are likely to cause an outage.

## Logs you need

An empty result doesn't prove nothing happened if the log was never collected. Check that you have:

- Defender for Endpoint on every internet-facing server, including Linux
- Microsoft Entra audit logs, user sign-ins, service principal sign-ins and Microsoft Graph activity logs in Log Analytics
- IIS, App Service HTTP, and Application Gateway access and WAF logs
- Key Vault, Storage, Azure Activity and Azure DevOps audit logs

## Hardening

- **Patch and rotate:** patch internet-facing apps promptly, including [CVE-2026-105519 and CVE-2026-142748](https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/) in ASP.NET and IIS. If you suspect compromise, rotate machine keys and application secrets too, because stolen keys can still work after patching.
- **Web traffic:** run WAF in prevention mode with rate limiting and bot protection, and restrict outbound traffic from web servers.
- **Exchange servers:** turn on the [Block Webshell creation for Servers](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) attack surface reduction rule.
- **Sign-in:** require phishing-resistant MFA for administrators, block legacy authentication, and apply Conditional Access to workload identities.
- **Secrets:** turn on secret scanning and push protection, prefer managed identities, and limit how long application secrets last.
- **Permissions:** restrict app registration and consent, and use least-privilege RBAC with PIM.
- **Response:** keep automatic attack disruption on in Defender XDR. Consider decoys and honeytokens, such as Sentinel Deception, to catch agents early.

## Turning an article into detections with Perception

Microsoft's video [Detect Emerging Threats Playbook to Stay Ahead of AI-Powered Attacks](https://youtu.be/Jv07jpqFsEU) (24 December 2026 AEDT, 3:07) runs an ARTEX article through the **Detect emerging threats** playbook in Microsoft Perception. Tal (Microsoft Threat Intelligence) and Yaniv (Principal PM, Microsoft Perception) present it.

1. Choose **Run Agentic Playbook** on a Microsoft article or an external URL.
2. The Threat Intelligence Agent and Detection Authoring Agent read the research, check which logs you already ingest, and propose custom detections that suit your environment.
3. An engineer opens each proposed rule in the custom detection wizard to tune, approve or reject it. Nothing goes live without that approval.

The Threat Intelligence Agent also returns starter KQL hunting queries. Microsoft's [threat-led operating guide](https://learn.microsoft.com/en-us/security/agentic-security/operations/threat-led) warns that a **Ready to deploy** label or zero historical hits doesn't prove a detection works.

## Microsoft sources

| Date (2026) | Source | Main point |
|---|---|---|
| 21 October | [Storm-0940 uses ARTEX in the ConnectWise supply chain compromise](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) | Less than three hours from first targeting to privileged cloud access. Includes queries for service principal sign-ins, Graph activity and Key Vault reads. |
| 5 November | [Agentic AI tooling used to find and abuse exposed secrets](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/) | In one case, five minutes from searching GitHub for secrets to Key Vault exfiltration. |
| 6 November | [ARTEX abuse expands to the financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) | Storm-3358 exploits anonymous file upload and SSRF, then fetches remote access trojans with `curl` and `netcat`. |
| 25 November | [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | Architecture, default user agents, host signals, mitigations and six hunting queries. |
| 29 November | [Defending against ARTEX with Microsoft Perception](https://www.microsoft.com/en-us/security/blog/2026/11/29/defending-against-artex-with-microsoft-perception/) | Three detections rated ready: web servers starting shells, executables written to web roots, and password spray followed by a successful sign-in. |
| 11 December | [Beyond patching: protecting against AI-enabled attacks](https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/) | Active exploitation of ASP.NET and IIS flaws, and why patching alone isn't enough. |
| 14 December | [Agentic framework used in a software supply chain attack](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) | The DEUTZ updater attack, with seven script versions in under two hours. Microsoft has low confidence that the framework was ARTEX. |
| 21 December | [New agentic defences against ARTEX](https://www.microsoft.com/en-us/security/blog/2026/12/21/meeting-the-pace-of-ai-powered-attacks-new-agentic-defenses-against-artex/) | 12,551 public hosts potentially linked to ARTEX and its variants across 71 countries. This counts hosts, not attacks. New Perception playbooks are in preview. |

To protect your own AI, see:

- [Defender security for AI](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/defender-security-for-ai)
- [AI agent detection and protection](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection)
- [AI agent inventory (`AgentsInfo`)](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-inventory)
- [Discover local AI agents and MCP servers](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents)
- [Purview guidance on data leaks to shadow AI](https://learn.microsoft.com/en-us/purview/deploymentmodels/depmod-data-leak-shadow-ai-step1)

This is an independent community guide. Microsoft, ASD and the ACSC haven't endorsed it.
