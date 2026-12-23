# Testing this pack in ISOC

[Integrated Security Operations Center (ISOC)](https://learn.microsoft.com/en-us/defender-xdr/isoc-overview) puts Sentinel's SIEM features inside Microsoft Defender. This page says which parts of the pack should work there, and how to check.

> **No live results yet.** Everything under "Expected" comes from Microsoft's documentation. The results table is blank until someone runs it.

## What should deploy where

Microsoft supports [two deployment targets](https://learn.microsoft.com/en-us/defender-xdr/deploy-content-integrated-security-operations). A tenant with no workspace can only take custom detections and Defender workbooks.

| Content | Rules | Tenant only, no workspace | ISOC or Sentinel workspace |
|---|---:|---|---|
| Rules on Defender tables (`detections/defender-xdr/`) | 17 | Yes | Yes |
| Rules on Entra and firewall logs only (`detections/sentinel/`) | 11 | No, they need a workspace holding those logs | Yes |

The 11 workspace-only rules include all 7 Agent ID rules.

## Known gaps before you start

- **No Bicep for custom detections.** Repository connections deploy custom detections as [Bicep using the Microsoft Security extension](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-content#deploy-custom-detection-rules-as-code-preview). This pack ships Microsoft Graph JSON, so use `deploy/deploy_defender_xdr.py` for now.
- **Rules that look back 14 days need 14 days of data.** Two Agent ID rules find known agents and blueprints from earlier sign-ins, and one compares networks. They work poorly in a new workspace.
- **Preview limits.** Custom detections deployed this way don't support custom details, or a custom frequency for Sentinel data.

## Test steps

Use a test tenant. Nothing here needs production data.

1. Record the licence, whether the tenant was onboarded to ISOC or moved from Sentinel, and the date.
2. Deploy the Defender rules with the script in dry-run mode, then disabled, then enabled.
3. Create a workspace, connect Microsoft Entra ID, and deploy `deploy/azuredeploy.json`.
4. Open each rule in the Defender portal and run its query.
5. Trigger one rule of each kind and time how long the incident takes to appear.
6. Check that the alert has the right entities, and that the incident isn't merged with something unrelated.

## Results

| Test | Expected | Result | Notes |
|---|---|---|---|
| Defender rules deploy with no workspace | 17 created | | |
| ARM template deploys to an ISOC workspace | 28 created | | |
| Every query runs without a schema error | 28 of 28 | | |
| Rules appear in the Defender portal | Yes | | |
| Entities map to the right account, device or IP | Yes | | |
| Time from event to incident, Defender rule | Record it | | |
| Time from event to incident, Sentinel rule | Record it | | |
| Incidents correlate sensibly | Yes | | |
| 90-day Defender retention is visible | Preview | | |

Remove tenant names, user names and IP addresses before you publish results.
