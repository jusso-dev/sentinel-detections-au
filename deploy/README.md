# Packaging and Deployment

Deploy the Microsoft Sentinel analytics rules pack or Microsoft Defender XDR custom detection rules using least-privilege permissions.

> This is an independent community project. It is not produced, endorsed or supported by ASD, the ACSC or Microsoft. Test rules in a non-production workspace before enabling in production.

## Import in the Defender portal

Start with the [Defender import guide](defender-imports.md). Extract the **defender-imports** ZIP and use rules.csv to choose an Analytics batch or a native Repositories pack. Existing rules can be managed in Defender without importing them again.

## Option 1: Deploy to Microsoft Sentinel (ARM Template)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2Fsentinel-detections-au%2Fmain%2Fdeploy%2Fazuredeploy.json)

The combined ARM template at [deploy/azuredeploy.json](azuredeploy.json) deploys all scheduled analytics rules from `detections/sentinel/arm/` into a Microsoft Sentinel workspace. By default, `enableRulesOnDeploy` is `false` so your SOC team can review data connectors and thresholds before enabling alerting.

### Least-privilege Azure RBAC

Assign the **Microsoft Sentinel Contributor** role scoped to the target Resource Group containing the Log Analytics workspace (see [Permissions in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/roles)).

### Deploy with Azure CLI

```bash
az deployment group create \
  --resource-group rg-sentinel-au \
  --template-file deploy/azuredeploy.json \
  --parameters workspace=law-sentinel-au enableRulesOnDeploy=false
```

To rebuild `deploy/azuredeploy.json` after editing rules:

```bash
python -m pipeline.render
python -m pipeline.package
```

## Option 2: Bulk import to Microsoft Sentinel with Drover

[Drover](https://github.com/jusso-dev/drover) reads [drover.yaml](../drover.yaml) at the root of this repository. It shows what will change before it changes anything, and you can run it again to update rules. Individual rule files can start enabled. Review their states before importing and use `--skip-existing-enabled` to protect enabled rules on later runs. Delete the line of any pack you do not collect data for.

```bash
export SENTINEL_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000000
export SENTINEL_RESOURCE_GROUP=rg-sentinel-au
export SENTINEL_WORKSPACE_NAME=law-sentinel-au

# 1. Compile every rule against the tables in your own workspace
drover schema export schema.json
drover validate drover.yaml --schema schema.json

# 2. Preview, check enabled states, then import
drover apply drover.yaml --dry-run
drover apply drover.yaml

# 3. Estimate alert volume before you enable anything
drover backtest drover.yaml --days 7
```

Assign the **Microsoft Sentinel Contributor** role, as for option 1.

## Option 3: Deploy to Microsoft Defender XDR via Microsoft Graph

The script [deploy/deploy_defender_xdr.py](deploy_defender_xdr.py) deploys rendered rules from `detections/defender-xdr/*.json` using the official [Microsoft Graph security detectionRule API](https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules).

### Least-privilege permissions

Request only the minimum required Microsoft Graph permission and Defender XDR RBAC scope:

- **Dry-run / read-only inspection:** `CustomDetection.Read.All`
- **Create or update rules (`--apply`):** `CustomDetection.ReadWrite.All`
- **Defender XDR Unified RBAC:** *Detection tuning (Manage)* (see [Microsoft Defender XDR Unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/manage-rbac))

### Example usage

Use a placeholder tenant ID (`00000000-0000-0000-0000-000000000000`) below and replace it locally with your own tenant ID. Never commit access tokens or tenant IDs.

```bash
# 1. Preview changes in read-only dry-run mode (default)
python deploy/deploy_defender_xdr.py --rules-dir detections/defender-xdr

# 2. Obtain a short-lived Graph access token for your tenant and apply (rules deployed disabled by default)
export GRAPH_ACCESS_TOKEN="$(az account get-access-token --tenant 00000000-0000-0000-0000-000000000000 --resource https://graph.microsoft.com --query accessToken -o tsv)"
python deploy/deploy_defender_xdr.py --rules-dir detections/defender-xdr --apply
```

Use `--include` to import one pack at a time, for example `--include 'soc_endpoint_*'`. A rule the service rejects is listed under `failed`, the rest still import, and the script exits with code 1.

Pass `--update` to update existing rules matching the rule id or `displayName`, and `--enable` only when ready to activate rules immediately.

See [Defender portal cutover](portal-readiness.md) for the disabled Repositories pilot, lake hunting and rollback.
