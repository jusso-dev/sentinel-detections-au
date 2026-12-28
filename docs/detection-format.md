# Detection Rule Format and Dual Packaging

This repository maintains a single canonical YAML source format in `detections/rules/` and renders it into both **Microsoft Sentinel** (analytics rule YAML and ARM JSON) and **Microsoft Defender XDR** (Microsoft Graph `detectionRule` JSON) artefacts.

> This is an independent community project. It is not produced, endorsed or supported by ASD, the ACSC or Microsoft.

## Official Microsoft references

- [Create custom analytics rules in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-custom)
- [Microsoft.SecurityInsights/alertRules ARM reference](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/alertrules)
- [Map data fields to entities in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference)
- [Create and manage custom detection rules in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Graph security detectionRule resource type](https://learn.microsoft.com/en-us/graph/api/resources/security-detectionrule)

## Rendering workflow

Run the renderer after adding or editing any rule in `detections/rules/`:

```bash
python -m pipeline.render
```

CI verifies that all rendered files in `detections/sentinel/yaml/`, `detections/sentinel/arm/` and `detections/defender-xdr/` match the canonical source rules and validate against their respective JSON Schemas:

```bash
python -m pipeline.render --check
```

## Field mapping

| Canonical field (`detections/rules/*.yaml`) | Microsoft Sentinel YAML | Microsoft Sentinel ARM (`alertRules`) | Microsoft Defender XDR (`detectionRule` JSON) |
| --- | --- | --- | --- |
| `id` | `id` | `name` (`[concat(parameters('workspace'), '/Microsoft.SecurityInsights/', '<id>')]`) | `id` |
| `name` | `name` | `properties.displayName` | `displayName` and `detectionAction.alertTemplate.title` |
| `description` | `description` | `properties.description` | `description` and `detectionAction.alertTemplate.description` |
| `severity` (`Informational`/`Low`/`Medium`/`High`) | `severity` | `properties.severity` | `detectionAction.alertTemplate.severity` (lowercased) |
| `status` | `status` (`enabled` is always `false`) | `properties.enabled` (`true` for `production`, `false` for `experimental`/`deprecated`) | `status` (`enabled` for `production`, `disabled` otherwise) |
| `query_frequency` (`PT1H`, `PT3H`, `PT12H`, `P1D`) | `queryFrequency` | `properties.queryFrequency` | `schedule.frequency` (`PT1H`, `PT3H`, `PT12H`, `P1D`, or converted from `defender_xdr.period`) |
| `query_period` | `queryPeriod` | `properties.queryPeriod` | Implicit in Defender XDR schedule lookback |
| `trigger_operator` (`gt`, `lt`, `eq`, `ne`) | `triggerOperator` | `properties.triggerOperator` (`GreaterThan`, `LessThan`, `Equal`, `NotEqual`) | Fires on any returned rows |
| `trigger_threshold` | `triggerThreshold` | `properties.triggerThreshold` | Fires on any returned rows |
| `tactics` | `tactics` | `properties.tactics` | `detectionAction.alertTemplate.tactics` (`defender_xdr.category` first when set) |
| `techniques` | `relevantTechniques` | Split into `properties.techniques` (parent `Txxxx`) and `properties.subTechniques` (`Txxxx.yyy`) | Listed under each matching entry in `detectionAction.alertTemplate.tactics` |
| `ism_controls` | Embedded in description metadata | `properties.customDetails.ISMControls` | Included in `recommendedActions` |
| `advisories` | Embedded in description metadata | `properties.customDetails.ACSCAdvisories` | Included in `recommendedActions` |
| `required_data_connectors` | `requiredDataConnectors` | Preserved in ARM metadata | Not required (uses XDR Advanced Hunting tables) |
| `entity_mappings` | `entityMappings` | `properties.entityMappings` | `detectionAction.alertTemplate.entityMappings`, built from the columns the query returns |
| `custom_details` | `customDetails` | `properties.customDetails` | Not rendered |
| `event_grouping` (`SingleAlert`, `AlertPerResult`) | `eventGroupingSettings.aggregationKind` | `properties.eventGroupingSettings.aggregationKind` (`SingleAlert` when unset) | Not rendered |
| `query` | `query` | `properties.query` | `queryCondition.queryText` |

## What the renderer changes

- **Time column.** Write Defender tables with `Timestamp`. The Sentinel output uses `TimeGenerated`, the time column in the [Azure Monitor table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents).
- **ATT&CK version.** Write techniques from ATT&CK v20. The rendered output uses the closest v18 technique, because [Microsoft Sentinel is aligned to v18](https://learn.microsoft.com/en-us/azure/sentinel/mitre-coverage).

## Matching text with `has`

`has` and `has_any` [match whole terms](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators), which are unbroken runs of letters and digits. So `has "-enc"` does not match `-EncodedCommand`, and `has " -p"` does not match `-pSecret`. Use `matches regex`, `startswith` or `contains` for part of a term. The test harness follows the same rule.

## Sample data

A sample row can set `_repeat: N` to stand for N rows. `{i}` in a string value becomes 1 to N.

Set `_IngestionTime` on a sample row to stand for a record that arrived late. Otherwise `ingestion_time()` returns `TimeGenerated`. List watchlist rows under the watchlist alias.

## Defender XDR query requirements

Per [Microsoft Defender XDR custom detection requirements](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#required-columns-in-the-query-results), any rule targeting `defender_xdr` must project `Timestamp` and an identifying column such as `DeviceId`, `ReportId`, `AccountObjectId`, `AccountSid` or `NetworkMessageId`. The static KQL validator enforces this in CI.

Defender XDR rules rendered by this repository leave out `detectionAction.automatedActions`, so deployments are alert-only until an organisation explicitly approves automated containment actions.
