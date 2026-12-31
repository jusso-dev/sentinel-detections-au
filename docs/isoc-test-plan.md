# Testing this pack in ISOC

[Integrated Security Operations Center (ISOC)](https://learn.microsoft.com/en-us/defender-xdr/isoc-overview) puts Sentinel's SIEM features inside Microsoft Defender. This page says which parts of the pack should work there, and how to check.

> **No live results yet.** Everything under "Expected" comes from Microsoft's documentation. The results table is blank until someone runs it.

## What should deploy where

Microsoft supports [two deployment targets](https://learn.microsoft.com/en-us/defender-xdr/deploy-content-integrated-security-operations). A tenant with no workspace can only take custom detections and Defender workbooks.

Use the [Defender import bundle](../deploy/defender-imports.md). Count rows in rules.csv for Analytics and non-empty repositories entries for native candidates. These sets overlap. Test them in separate environments or use disjoint selections.

## Known gaps before you start

- **Rules that look back 14 days need 14 days of data.** Two Agent ID rules find known agents and blueprints from earlier sign-ins, and one compares networks. They work poorly in a new workspace.
- **Preview limits.** The native bundle uses the XDR schedules and omits Sentinel custom details. Check playbook dependencies before switching.

## Test steps

Use a test tenant. Nothing here needs production data.

1. Record the licence, whether the tenant was onboarded to ISOC or moved from Sentinel, and the date.
2. Compile a selected Repositories template. Sync to a lab and verify disabled state before enabling one ID.
3. Connect the required sources in a lab workspace and import one Analytics JSON batch at a time.
4. Open each rule in the Defender portal and run its query.
5. Trigger one rule of each kind and time how long the incident takes to appear.
6. Check that the alert has the right entities, and that the incident isn't merged with something unrelated.

## Results

| Test | Expected | Result | Notes |
|---|---|---|---|
| Defender rules deploy with no workspace | Selected native count | | |
| Analytics files import into an ISOC workspace | Selected Analytics count | | |
| Every query runs without a schema error | All selected queries | | |
| Rules appear in the Defender portal | Yes | | |
| Entities map to the right account, device or IP | Yes | | |
| Time from event to incident, Defender rule | Record it | | |
| Time from event to incident, Sentinel rule | Record it | | |
| Incidents correlate sensibly | Yes | | |
| 90-day Defender retention is visible | Preview | | |

Remove tenant names, user names and IP addresses before you publish results.
