# Defender portal cutover

[Sentinel support in the Azure portal ends after 31 March 2027](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal). Use the Defender portal for Sentinel operations. The Azure deployment button provisions ARM resources. It does not migrate detections.

For all packs, see [Defender imports](defender-imports.md). Use the endpoint pilot below only as a separate alternative for its 14 rules. The full bundle includes these IDs.

## Custom detections pilot

[Repositories preview](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-content) requires an onboarded workspace, an eligible Defender XDR licence and repository permissions. The [pilot](custom-detections/endpoint.bicep) reads 14 rendered XDR definitions for ClickFix, remote access tools, ransomware precursors and impact, and Teams help desk impersonation. It keeps their IDs, schedules, entity columns and ATT&CK mappings. The empty enabledIds list disables every pilot rule even if its source Graph JSON is enabled. Sync can overwrite existing rules. Compare IDs with the existing XDR inventory and back up settings before connecting. Never manage the same ID with Graph and Repositories concurrently.

1. In a separate deployment repository preserve the paths of bicepconfig.json, deploy/custom-detections and the referenced detections/defender-xdr JSON files. Pin a reviewed release. Run the tests below. Building fetches the Microsoft extension and makes no deployment.
2. In Defender, use Microsoft Sentinel > Content management > Repositories. Scope the connection to the pilot folder and select Custom Detection Rules. Verify that the preview accepts relative file references, mapping IDs and disabled state in a lab. If the sync worker cannot resolve the files, stop and keep Sentinel enabled.
3. Start with one source table. Use [SOC optimisation](https://learn.microsoft.com/en-us/azure/sentinel/transition-soc-optimization-recommendations) to inventory dependencies. Test each [custom detection](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) in Advanced Hunting. Confirm event timestamp, ReportId and device or account identity belong to the same event. Test joins such as MessageEvents with DeviceProcessEvents before retiring either source.
4. Add selected rule IDs to enabledIds only in the deployment copy. Keep Sentinel active during comparison. Suppress duplicate response automation during overlap. Replay benign test events and compare counts, delay, incident grouping, mappings, thresholds and downstream playbooks for a full lookback and schedule. Keep all unresolved dependencies on analytics, including the 14-day new remote tool baseline with TI and the ingestion-time remote support correlation.
5. After parity, disable matching Sentinel schedules individually. Stop duplicate ingestion only after every remaining rule, workbook, hunt, automation and retention requirement has an alternative. For rollback restore ingestion, verify fresh rows and baseline continuity, re-enable Sentinel, then disable the XDR pilot. Account for any missing history.

```sh
python -m pipeline.render --check
python -m pipeline.kql_harness
python -m pytest -q
bicep build deploy/custom-detections/endpoint.bicep --stdout > /dev/null
```

## Lake investigation

Run the [OAuth read spike hunt](../hunting/data-lake/soc_hunt_oauth_read_spike.yaml) in [Data lake exploration](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-queries). It uses successful Graph reads and external owners observed in non-interactive sign-ins. It can include Microsoft-owned apps and misses app-only activity without that owner evidence. Review publisher ownership before escalation. The scheduled rule also covers CloudAppEvents and other sign-in sources. Keep it and its dependencies on analytics. Before changing [table tiers](https://learn.microsoft.com/en-us/azure/sentinel/manage-table-tiers-retention), check eligibility, retention, real-time dependencies and rollback in a lab.

## Diagnostic sources and enrichment cost

Only 22 canonical rules reference AzureDiagnostics. Generated YAML, ARM and test files repeat those references. [Front Door](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-cdn-profiles-logs) and [public IP DDoS](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-network-publicipaddresses-logs) still publish legacy categories. Preserve them. Check [gateway access](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwaccesslogs) and [firewall](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwfirewalllogs) separately. Azure Firewall rules already use [structured logs](https://learn.microsoft.com/en-us/azure/firewall/firewall-structured-logs). Both Entra connector IDs remain in [Microsoft's validator](https://github.com/Azure/Azure-Sentinel/blob/master/.script/tests/detectionTemplateSchemaValidation/ValidConnectorIds.json).

227 queries reference ThreatIntelIndicators. 219 use the direct 14-day filter. A [workspace function](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/functions) packages a query and would add a deployment dependency. It provides no shared result cache across scheduled executions. [Materialisation](https://learn.microsoft.com/en-us/kusto/query/materialize-function?view=azure-monitor) lasts one query. A periodic summary would introduce lag for revocations, expiry, deletions and new indicators. It cannot guarantee identical joins. Keep the inline queries until a lab comparison establishes freshness and matching semantics for each observable type.
