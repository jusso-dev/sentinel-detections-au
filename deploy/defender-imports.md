# Import detections in Microsoft Defender

Moving an existing Sentinel workspace to the [Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal) keeps its analytics rules. Check the workspace and existing rule IDs before importing anything. Export a backup first. Replacing a rule can disable it or overwrite tuning.

Download **defender-imports** from the latest successful [main CI run](https://github.com/jusso-dev/sentinel-detections-au/actions/workflows/ci.yml?query=branch%3Amain) or use a [release](https://github.com/jusso-dev/sentinel-detections-au/releases) that includes the ZIP. Extract it into a fresh directory. Open **rules.csv** to find the rule, stable ID and file paths. Each row represents one detection. Choose one deployment path per row.

## Sentinel analytics in the Defender portal

1. In the [Defender portal](https://security.microsoft.com/), select the connected lab workspace. Open **Investigation & response > Detection > Analytics**. Check [workspace limits](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-service-limits), data connectors, tables and watchlists first.
2. Select **Import**, then one JSON file from **analytics/**. [Microsoft's preview importer](https://learn.microsoft.com/en-us/azure/sentinel/import-export-analytics-rules) accepts up to 50 rules per file. Files are grouped by subject and numbered. The workspace files contain rules offered only as analytics in this bundle. Dual files contain rules with a native alternative. Skip dual files already managed through Repositories.
3. Check for existing IDs before confirming. Stop on unexpected replacements. Verify the count, disabled state, KQL, schedule, entities, custom details and ATT&CK mappings against the index and source. The [preview ARM schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2025-10-01-preview/alertrules) preserves sub-techniques.
4. Test queries on representative data and tune thresholds. Enable one reviewed rule at a time. Verify alert grouping, incident creation and automation before expanding. To roll back, disable new rules and restore any replaced definitions from the backup.

The combined azuredeploy.json is for ARM deployment. Keep the ZIP, data files, Graph payloads and Bicep out of the Analytics file picker.

## Native Defender custom detections

For an existing deployment, check [SOC optimisation migration recommendations](https://learn.microsoft.com/en-us/azure/sentinel/transition-custom-detections-automatic) first. For a new deployment, check [target support](https://learn.microsoft.com/en-us/defender-xdr/deploy-content-integrated-security-operations), licensing, permissions and [Repositories preview prerequisites](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-content#deploy-custom-detection-rules-as-code-preview).

1. Choose a small pilot. Copy bicepconfig.json to the deployment repository root, the chosen **repositories/** Bicep file and its matching **data/** JSON, preserving both directories. Review the whole file before connecting. Never manage overlapping IDs with the separate endpoint pilot, Graph or another repository.
2. Run the query in Advanced Hunting. Check [event and impacted asset fields](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules), including same-event Timestamp and ReportId, and DeviceId for endpoint data. The generator checks projected names. Confirm real values, permissions, scope and lookback in a lab. Rows flagged for event review stay on Analytics.
3. Review the [mapping differences](https://learn.microsoft.com/en-us/azure/sentinel/transition-custom-detections). The native option uses the first rendered tactic and one identifier per entity, preferring device IDs, account IDs and hashes. It omits compound mail message and registry value mappings. For the QR campaign it maps the sender mailbox. Confirm the intended affected asset. Retain Analytics where custom details, mappings or automation need full fidelity.
4. In **Microsoft Sentinel > Content management > Repositories**, scope sync to the repositories folder and select **Custom Detection Rules**. Confirm relative files resolve and all rules arrive disabled. To enable a reviewed rule, add its ID to enabledIds in the deployment copy. Preserve that list when updating.
5. Compare both paths for a full lookback and schedule with duplicate response actions suppressed. Retire the corresponding analytics rule only after parity. Retain ingestion until every other dependency is accounted for. If needed restore ingestion and analytics coverage before disabling the native replacement.

## Build locally

From the source repository root with development dependencies installed, run the first command for the complete ZIP or the second for one rule. Repeat --rule to select several. Use a fresh extraction directory for each build.

```sh
python -m pipeline.defender_imports
python -m pipeline.defender_imports --rule soc_endpoint_clickfix_paste --output dist/clickfix.zip
```

The default output is dist/defender-imports.zip. The build needs no tenant access. Offline checks cover packaging and compilation. Portal acceptance, sync and alert behaviour need a lab.
