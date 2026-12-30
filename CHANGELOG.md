# Changelog

All notable changes to `sentinel-detections-au` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **SOC baseline** (`detections/rules/soc_*.yaml`) and [guide](docs/soc-baseline.md): seven packs for identity, endpoint, email, Microsoft 365, Azure, network and SOC health. Compiled against the documented Microsoft table schemas and tested against sample data only.
- **Bulk import with Drover** ([drover.yaml](drover.yaml)): imports every Microsoft Sentinel rule, disabled, with one line for each pack.
- **Workload identity rules** (`detections/rules/workload_*.yaml`) and [guide](docs/workload-identities.md): 13 experimental Microsoft Sentinel rules for service principals, app registrations and managed identities, including credential spraying, brute force and threat intelligence matches, with one watchlist for exemptions and crown jewels. Compiled against documented columns and tested against sample data only.
- Rules can set `custom_details` and `event_grouping`, which render to Microsoft Sentinel custom details and alert grouping.
- `deploy_defender_xdr.py --include` imports one pack at a time. The script now waits when Microsoft Graph throttles it, carries on past a rule the service rejects, and lists it under `failed`.
- The KQL test harness supports more functions, and `_repeat` for sample rows.

- **Active Directory pack** (`soc_ad_*`, issue #49): 17 experimental rules on domain controller, AD CS and AD FS Security events: DCSync by replication rights and RPC filter audit, Kerberoasting, AS-REP roasting, AD CS SAN requests and template changes, first certificate logon, shadow credentials, delegation and pre-authentication changes, privileged group members, AdminSDHolder and domain ACL changes, Group Policy code execution, machine account abuse, cleared security logs, AD FS DKM key reads, SID history and NTDS.dit theft, plus on-premises password spray.
- **11 more endpoint rules** (`soc_endpoint_*`, issue #49): credential store dump files, vulnerable drivers, mass service stops, remote execution fan-out, remote access tools new to the organisation, remote support followed by reconnaissance, portable Node.js implants, wiped forensic traces, ESXi ransomware commands, WinRM from a new source, and non-browser processes touching browser password, cookie and key stores. Ten existing endpoint rules gained the stronger logic and keep their ids.
- **11 more email and Microsoft 365 rules** (`soc_email_*`, `soc_m365_*`, issue #50): phishing click then a sign-in from a new network, QR code phishing campaigns, external Teams contact followed by a remote access tool, first contact from a Teams guest, send bursts and download spikes against each user's own baseline, Intune mass device wipe, scripts from a new Intune admin and Intune guardrails removed, apps reading mail for the first time, and third-party OAuth apps reading far more mail or files than their 14-day baseline. All experimental, tested against sample data only.
- Nine email and Microsoft 365 rules gained the stronger logic from the same source and keep their ids: phishing URL click, email bombing, inbox forwarding rule, mailbox delegation, audit disabled, and four renamed rules: 'Exchange Mail Flow Rule, Connector or Forwarding Setting Changed', 'eDiscovery Search, Case or Export Activity', 'Burst of Anonymous Links or External Sharing in SharePoint or OneDrive' and 'External Sharing or Access Policy Changed in SharePoint or Teams'.
- **26 more Entra ID identity rules** (`soc_identity_*`, issue #47): device code sign-in from a new network or with session replay, MFA method or device registration from a new network or after a risky sign-in, SyncJacking source anchor tampering, Conditional Access policies disabled or weakened, named locations, sign-ins with no Conditional Access, report-only would-have-blocked, block-then-success, Conditional Access bypass client IDs, unmanaged devices on sensitive apps, unbound tokens and continuous access evaluation, risky users still signing in, risk dismissed, sessions across networks, unusual PIM activation and role settings, admin authentication method changes, reset then new-IP sign-in, guests given privilege, sync account misuse, external tenant sign-ins, low and slow password spray, and privileged sign-ins without phishing-resistant MFA. All experimental, tested against sample data only.
- Nine identity rules gained the stronger logic from the same source and keep their ids, so upserting updates deployed copies: device code sign-in, cross-tenant access (now every trust, sync and multitenant organisation change, labelled by what it turned on), authentication methods policy, break-glass sign-in, legacy authentication, high-risk user, MFA fatigue, anonymous IP and bulk user deletion.
- **20 network flow and perimeter rules** (`soc_network_flow_*`, `soc_network_perimeter_*`, issue #53): traffic with threat intelligence addresses, management ports exposed to the internet and brute forced, internal port scans, new lateral admin paths, large outbound transfers, new outbound ports, beaconing, external DNS resolvers, unknown private ranges, NSG deny spikes, mining pools, flow log gaps and PaaS endpoints reached publicly from flow logs; DNS NXDOMAIN storms, risky web categories allowed, egress deny spikes, rules opened by a change, unusual Bastion sessions and VPN gateway changes at the perimeter. `soc_network_dns_tunnel` now also reads Azure Firewall DNS logs and `soc_network_ddos_attack_detected` the DDoS metrics; both keep their ids.
- **Seven experimental Microsoft Entra Agent ID rules** (`detections/rules/agentid_*.yaml`): blueprint secrets and credentials, agents that add credentials, permissions over agents, tenant-wide agent consent, new networks and Conditional Access blocks. Tested against sample data only.
- **ISOC test plan** ([docs/isoc-test-plan.md](docs/isoc-test-plan.md)): what should deploy where, and a blank results table.
- **AI threat hunting pack** (`hunting/ai-threats/`) and [guide](docs/ai-threat-hunting.md): eight queries for agentic attack frameworks such as ARTEX and for local AI agents with risky settings, with Microsoft's advice on triage, logging and hardening. Checked against documented schemas only, not run in a live tenant.
- **KQL test harness**: samples can cover several tables and set `now`, and queries can use tabular `let`, `ago()`, `parse_json()` and `leftanti` or `leftsemi` joins.
- **KQL test harness** runs the KQL used by the imported packs: `order by`, `sort by`, `top`, `top-nested`, `distinct`, `project-away`, `project-rename`, `project-reorder`, `serialize`, `lookup`, `mv-apply`, every join kind, joins on a subquery or on `$left.A == $right.B`, inline `datatable`, user-defined functions, `toscalar()`, `in` with a subquery, arithmetic, `between`, verbatim strings, and many more [scalar](https://learn.microsoft.com/en-us/kusto/query/scalar-functions) and [aggregation](https://learn.microsoft.com/en-us/kusto/query/aggregation-functions) functions.
- Rules can map the `AzureResource`, `Mailbox` and `SecurityGroup` [entity types](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference) for Microsoft Sentinel. Defender XDR has no equivalent for `AzureResource` or `SecurityGroup`, so they are left out there. A mailbox mapped by its primary address becomes a Defender XDR mailbox.
- The [SOC baseline guide](docs/soc-baseline.md) documents two more packs, `soc_ad_*` for Active Directory and `soc_devops_*` for Azure DevOps, and the logging each needs.

### Changed

- **The KQL test harness follows Kusto more closely.** Null now follows Kusto's three-valued logic (a null in `<`, `>`, `between` or `==` against a value is not true, while `!=` against a value is true), a missing string value equals `""`, aggregations ignore nulls, `make_set()` flattens arrays, `summarize` without `by` returns one row for no input, `mv-expand` of a null value returns one row, `tostring()` writes compact JSON, and right-hand join columns that clash with left-hand ones get a numeric suffix such as `Key1`.

### Removed

- **On-premises detections.** The pack now covers cloud native environments only. These rules from 1.0.0 are gone: `lotl_ntdsutil_ifm_dump`, `edge_fortinet_post_exploit_lateral`, `edge_fortinet_vpn_bruteforce_followup` and the hunting query `lotl_hunt_ad_discovery_commands`. The baseline has no rules for domain controllers, Defender for Identity or CEF firewalls. Importers do not delete rules, so remove any you already imported.

### Fixed

- **Five rules missed common attacks** because `has` matches whole terms, and the test harness did not. The harness is now strict.
  - `apt_archive_staging_exfil` 1.0.1 finds passwords attached to the switch, such as `-pSecret`, and split volumes.
  - `lotl_encoded_powershell` 1.0.1 finds every shortened form of `-EncodedCommand`, with a dash or a slash.
  - `waterplum_dev_node_python_c2_spawn` 1.0.1 finds the full `-EncodedCommand` switch.
  - `web_php_cgi_child_shell` 1.0.1 and `web_php_suspicious_file_drop` 1.0.1 find versioned PHP programs, such as `php8.2`.
- `soc_azure_privileged_role_assignment` 1.0.1 no longer alerts on role assignments that failed. It now looks back one day, so it can match a request to its result.
- `identity_ai_service_app_credential_add` 1.0.2 no longer alerts on service principal updates that did not change a credential.
- **Defender XDR import works with the current Microsoft Graph v1.0 API.** Payloads now send `id`, `status`, `schedule.frequency`, `tactics` and `entityMappings`. The fields used before were [removed on 2026-10-01](https://learn.microsoft.com/en-us/graph/api/resources/security-alerttemplate?view=graph-rest-beta).
- Sentinel rules on Defender tables use `TimeGenerated`, the time column in the Azure Monitor table reference.
- Rendered rules use ATT&CK v18 technique ids, which Microsoft Sentinel accepts.
- **ISM mapping follows the December 2026 release.** Three controls were wrong or withdrawn: ISM-1657 is application control, ISM-1621 covers PowerShell 2.0, and ISM-1144 and ISM-1690 no longer exist. Rules, hunting queries and advisories now use ISM-1228, ISM-1623, ISM-1650, ISM-1683 and ISM-2185.
- Rendered Sentinel YAML sets `enabled: false`, because some importers enable a rule when the field is missing.
- **Credential Added to Microsoft Entra ID Application or Service Principal** (`identity_ai_service_app_credential_add` 1.0.1): the rule matched the documented operation name, which has a hyphen, and missed events logged with an en dash. It now matches on `Certificates and secrets management`.

## [1.0.0] - 2026-11-22

### Added

- **ASD/ACSC source research and licensing policy** ([docs/advisory-sources.md](docs/advisory-sources.md)): documented public [cyber.gov.au](https://www.cyber.gov.au/) RSS feeds, HTML endpoints, CC BY 4.0 copyright terms and the repository storage rule (original summaries, structured metadata and canonical links only).
- **CI validation suite** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): `ruff` linting, JSON Schema validation, MITRE ATT&CK Enterprise v20.1 validation, static KQL syntax checks, style checks (no em dashes, no emojis, no secrets), rendered-output drift checks, datatable KQL test harness, coverage report checks and unit tests.
- **Advisory schema and curated advisories** ([schemas/advisory.schema.json](schemas/advisory.schema.json), `advisories/`): Draft 2020-12 JSON Schema and 10 mapped ASD/ACSC advisories and alerts.
- **Automated advisory watcher and extractor** ([pipeline/watcher.py](pipeline/watcher.py), [pipeline/extractor.py](pipeline/extractor.py), [.github/workflows/watch-advisories.yml](.github/workflows/watch-advisories.yml)): daily rate-limited, idempotent RSS watcher with deterministic ATT&CK, CVE, product and defanged IOC extraction plus optional opt-in LLM assist, always flagged for human review.
- **Canonical detection format and dual-target renderer** ([docs/detection-format.md](docs/detection-format.md), [pipeline/render.py](pipeline/render.py)): renders canonical YAML rules in `detections/rules/` to Microsoft Sentinel analytics YAML, Microsoft Sentinel ARM JSON templates and Microsoft Defender XDR Microsoft Graph `detectionRule` JSON payloads.
- **Seed detections and Living off the Land pack**: 21 dual-packaged canonical detection rules with positive and negative sample datasets plus 8 Living off the Land Defender XDR hunting queries (`hunting/lotl/`).
- **Datatable KQL test harness** ([pipeline/kql_harness.py](pipeline/kql_harness.py)): executes every canonical rule against positive and negative sample datasets in CI and generates standalone `datatable(...)` KQL snippets.
- **ASD ISM mapping, coverage report and ATT&CK Navigator layer** ([mappings/ism-controls.yaml](mappings/ism-controls.yaml), [mappings/attack-navigator-layer.json](mappings/attack-navigator-layer.json), [docs/coverage-report.md](docs/coverage-report.md)): maps rules and hunting queries to [ASD ISM controls](https://www.cyber.gov.au/ism) and generates an Enterprise ATT&CK Navigator v4.5 layer.
- **Packaging and deployment** ([deploy/azuredeploy.json](deploy/azuredeploy.json), [deploy/deploy_defender_xdr.py](deploy/deploy_defender_xdr.py), [deploy/README.md](deploy/README.md)): combined Sentinel ARM template with Deploy to Azure button and least-privilege Defender XDR Graph deploy script (dry-run and disabled-by-default).
- **Architecture diagrams** ([docs/architecture.md](docs/architecture.md)): GitHub-renderable Mermaid diagrams covering ingestion, review, CI gating and dual-target deployment.
- **Release workflow** ([.github/workflows/release.yml](.github/workflows/release.yml)): automated validation and packaged artefact publishing on version tags.
