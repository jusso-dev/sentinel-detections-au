# Workload Identity Detections

The `workload_*` rules detect compromised, misused or risky service principals, app registrations and managed identities in Microsoft Sentinel. They are written for a SOC that looks after several client tenants.

> This is an independent community project. It is not produced, endorsed or supported by ASD, the ACSC or Microsoft.

## Rules

Rules 1 to 13 run hourly. Rules 14 to 23 run hourly too, except rules 14, 17 and 19, which run daily. Every rule alerts on any result (threshold: more than 0). Each result is its own alert. All of them are `experimental` until you have run them against a client's own data.

| # | Rule | Severity | ATT&CK | Lookback | Alerts when |
| --- | --- | --- | --- | --- | --- |
| 1 | [Risky service principal](../detections/rules/workload_risky_service_principal.yaml) | High | Initial Access, Persistence, Privilege Escalation: T1078.004 | 14 days | A new medium or high detection, any leaked credential, or a rise in overall risk |
| 2 | [Credential added](../detections/rules/workload_credential_added.yaml) | High | Persistence, Privilege Escalation: T1098.001 | 1 day | A new secret, certificate or federated credential scores 2 or more (see below) |
| 3 | [High-privilege grant](../detections/rules/workload_privileged_grant.yaml) | High | Persistence, Privilege Escalation: T1098.003 | 1 day | A listed Graph permission or Entra role is granted to a service principal |
| 4 | [New network or country](../detections/rules/workload_rare_signin_location.yaml) | Medium | Initial Access, Persistence, Privilege Escalation: T1078.004 | 14 days | An established application signs in from somewhere new |
| 5 | [New sensitive resource](../detections/rules/workload_new_resource_access.yaml) | Medium | Lateral Movement, Privilege Escalation, Persistence: T1078.004, T1550.001 | 14 days | An established identity first uses Graph, Key Vault, Azure Resource Manager, Storage, SQL, Exchange or SharePoint |
| 6 | [Owner added](../detections/rules/workload_owner_added.yaml) | Medium | Persistence, Privilege Escalation: T1098 | 1 day | The owner added themselves, is a guest or an application, the application is a crown jewel, or it happened outside the change window |
| 7 | [Azure role at broad scope](../detections/rules/workload_azure_role_assigned.yaml) | High | Persistence, Privilege Escalation: T1098.003 | 1 day | Owner, Contributor or a similar role is assigned at subscription, management group or root scope |
| 8 | [Credential spray](../detections/rules/workload_secret_spray.yaml) | High | Credential Access, Initial Access: T1110.003, T1110.004, T1078.004 | 14 days | One address fails against 5 or more service principals, or 3 or more and also signs in to one |
| 9 | [Brute force, then sign-in](../detections/rules/workload_secret_bruteforce_success.yaml) | High | Credential Access, Initial Access: T1110.001, T1078.004 | 14 days | 5 or more bad credentials, then a sign-in from the same new address |
| 10 | [Sign-in from a malicious address](../detections/rules/workload_ti_signin.yaml) | High | Initial Access, Persistence, Privilege Escalation: T1078.004 | 14 days | A sign-in or bad credential comes from an address in threat intelligence |
| 11 | [Activity from a malicious address](../detections/rules/workload_ti_activity.yaml) | High | Initial Access, Persistence, Privilege Escalation: T1078.004 | 14 days | Graph, Azure or Key Vault is used from an address in threat intelligence |
| 12 | [Disabled service principal](../detections/rules/workload_disabled_signin.yaml) | Medium | Initial Access, Persistence: T1078.004 | 14 days | An address first tries to use a disabled service principal |
| 13 | [Graph permission probing](../detections/rules/workload_graph_permission_probing.yaml) | Medium | Discovery: T1526 | 2 days | Graph newly refuses 5 or more kinds of resource in an hour |
| 14 | [Risky Service Principal Still Signing In](../detections/rules/workload_risky_signin_continues.yaml) | High | Initial Access, Persistence: T1078.004 | 14 days | A service principal with open risk keeps signing in more than 4 hours after the risk was raised |
| 15 | [Service Principal Signed In With a New Credential From a New Network or Credential Type](../detections/rules/workload_new_credential_signin.yaml) | High | Persistence, Initial Access: T1098.001, T1078.004 | 14 days | A credential never used before signs in from a new network or with a new credential type, with who added it |
| 16 | [Service Principal Blocked by Conditional Access From a New Address](../detections/rules/workload_conditional_access_blocked.yaml) | Medium | Initial Access: T1078.004 | 14 days | Workload identity Conditional Access blocks a sign-in from an address it has not blocked before |
| 17 | [Dormant or First-Seen Third-Party Service Principal Signed In](../detections/rules/workload_dormant_signin.yaml) | Medium | Initial Access, Persistence: T1078.004, T1199 | 14 days | A service principal with no sign-in for 14 days, or a third-party one seen for the first time, signs in |
| 18 | [Service Principal Made a New Kind of Privileged Change Through Microsoft Graph](../detections/rules/workload_graph_privileged_write.yaml) | High | Persistence, Privilege Escalation: T1098.001, T1098.003 | 7 days | An application makes a kind of privileged Graph change it has not made in 7 days |
| 19 | [Service Principal With Several Signs of Compromise](../detections/rules/workload_compromise_score.yaml) | High | Initial Access, Credential Access, Persistence: T1078.004, T1110.001 | 14 days | Two or more weaker signals (risk, new network, new credential, threat intelligence, attack tools) line up for one application |
| 20 | [Service Principal Credential Used From a New Network While Still in Use](../detections/rules/workload_credential_replay.yaml) | High | Initial Access, Persistence: T1078.004 | 14 days | One credential is used from a new network and a known one at the same time |
| 21 | [Service Principal Sign-In Volume Far Above Its Baseline](../detections/rules/workload_signin_volume_spike.yaml) | Medium | Initial Access, Persistence: T1078.004 | 14 days | Sign-ins in the last complete hour are far above the application's own baseline |
| 22 | [Service Principal Signed In With an Attack Tool or a New Scripting Client](../detections/rules/workload_suspicious_user_agent.yaml) | Medium | Initial Access, Persistence: T1078.004 | 14 days | A named attack tool signs in, or an established application starts using a scripting client |
| 23 | [Service Principal Used Microsoft Graph From a New Network](../detections/rules/workload_new_network_graph_activity.yaml) | High | Initial Access, Persistence, Discovery, Collection: T1078.004, T1098.001, T1087.004, T1114.002 | 14 days | An application calls Microsoft Graph from a network it has not used before |

Each file holds the commented query, entity mappings, custom details and false positives. The hourly rules select records by `ingestion_time()`, so [records that arrive late](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay) are still checked once.

## Set up each client

### 1. Check the prerequisites

| Rules | Data needed | Where to turn it on | Licence |
| --- | --- | --- | --- |
| 1 | `RiskyServicePrincipals`, `ServicePrincipalRiskEvents` | Entra diagnostic settings, or the Microsoft Entra ID connector | [Microsoft Entra Workload ID Premium](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory). Entra ID P1 or P2 does not include it. |
| 2, 3, 6 | `AuditLogs` | As above | Any edition |
| 4 | `ServicePrincipalSignInLogs` | As above | Plan for Entra ID P1. Microsoft requires P1 or P2 to send sign-in logs, but does not say whether that covers this category. |
| 5 | `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` | As above | As for rule 4 |
| 8, 9, 12 | `ServicePrincipalSignInLogs` | As above | As for rule 4 |
| 10 | `ServicePrincipalSignInLogs`, and a feed that writes to `ThreatIntelIndicators` | As above, plus a [threat intelligence connector](https://learn.microsoft.com/en-us/azure/sentinel/understand-threat-intelligence) | As for rule 4 |
| 11 | `ThreatIntelIndicators`, and any of `MicrosoftGraphActivityLogs`, `AzureActivity` and `AZKVAuditLogs` | Entra diagnostic settings, the Azure Activity connector, and a diagnostic setting on each key vault | Entra ID P1 or P2 for the Graph logs |
| 13 | `MicrosoftGraphActivityLogs` | Entra diagnostic settings | [Entra ID P1 or P2](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview) |
| 7 | `AzureActivity` | Azure Activity connector on every subscription, plus a [diagnostic setting on the top management group](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) | None |

**Without Workload ID Premium, every rule except rule 1 still works.** Leave rule 1 off for those clients.

Run this in each workspace to see which tables have data:

```kusto
union isfuzzy=true withsource=TableName
    AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, AADServicePrincipalRiskEvents,
    AADRiskyServicePrincipals, AuditLogs, AzureActivity, MicrosoftGraphActivityLogs,
    AZKVAuditLogs, ThreatIntelIndicators
| where TimeGenerated > ago(14d)
| summarize Records = count(), FirstRecord = min(TimeGenerated), LastRecord = max(TimeGenerated) by TableName
```

An empty risk table can be normal, because it only fills when something is risky. Rules 4 and 5 need at least a week of history before they alert, and rule 9 needs a sign-in from more than a day ago.

### 2. Create the watchlist

Create a watchlist with the alias `WorkloadIdentities` and the search key `AppId`, using [this template](../deploy/watchlists/WorkloadIdentities.csv). Replace the example rows. The rules should still run without it, but then nothing is exempt and nothing counts as a crown jewel.

| Column | Use |
| --- | --- |
| `AppId`, `AppObjectId`, `ServicePrincipalId` | The three ids of an application. Fill in all of them, because each log records a different one. A managed identity has no `AppObjectId`. |
| `Tier` | `CrownJewel` for applications that hold high privileges or sensitive data |
| `Owners` | Sign-in names of approved owners, separated by `;`. Leave it blank to skip the owner check. |
| `ExemptRules` | Rules to turn off for this application, separated by `;`: `risk`, `credential`, `grant`, `location`, `resource`, `owner`, `rbac`, `spray`, `bruteforce`, `tisignin`, `tiactivity`, `disabled`, `probing`, `riskongoing`, `newcredential`, `blocked`, `dormant`, `graphwrite`, `score`, `replay`, `volume`, `useragent`, `graphlocation` (rules 14 to 23 in order) |

**Exempt as little as you can.** A build pipeline is a valuable target, so exempt it only from the rules it sets off. For `credential`, `grant`, `owner` and `rbac`, an exemption covers changes made *by* the application as well as changes made *to* it.

### 3. Set the change window

Rules 2 and 6 treat weekdays from 07:00 to 19:00 in `Australia/Sydney` as the change window. Edit `TimeZone`, `WindowStart` and `WindowEnd` for each client.

### How rule 2 scores a credential

| Reason | Score |
| --- | --- |
| Crown jewel application | 3 |
| Actor is not a listed owner | 3 |
| Federated credential | 2 |
| Outside the change window | 1 |
| The application already had a credential | 1 |
| Added by an application | 1 |

A routine rotation by a person in the change window scores 1 and does not alert. Raise `MinimumScore` if a client is noisy.

## Triage and containment

### If you confirm a compromise

1. **Stop new sign-ins.** In Entra, open the enterprise application and set **Enabled for users to sign in** to **No**, or run `Update-MgServicePrincipal -ServicePrincipalId <id> -AccountEnabled:$false`. Tell the client first if the application runs a production service.
2. **Remove the attacker's access.** Delete credentials, federated credentials, owners and permissions that nobody can account for. Check the application *and* the service principal, because each can hold credentials.
3. **Rotate what is left**, and any secret the identity could read, such as those in Key Vault.
4. **Allow for existing tokens.** A token already issued can keep working until it expires, so watch sign-ins and Graph activity after you contain it.

You cannot remove a credential from a managed identity, because Azure manages it. Remove its role assignments, detach it from the resource, and investigate the resource it runs on.

### 1. Risky service principal

- Open **ID Protection > Risky workload identities** and read the detection type and `Signals`.
- For leaked credentials, find where the secret was exposed, such as a public repository or a build log.
- Compare recent sign-ins in `AADServicePrincipalSignInLogs` with the usual address, network and credential key id.
- Check `AuditLogs` for changes the service principal made since the risk began.
- Contain: disable the service principal, rotate its credentials, then mark it as compromised, or dismiss the risk if it was benign.

### 2. Credential added

- Ask the actor or a listed owner for the change record. Contact them outside email if their account may be compromised.
- Match the key id in `Credentials` to the application's current credentials in Entra.
- For a federated credential, check that the client owns the issuer and subject, such as the GitHub organisation and repository.
- Search `ServicePrincipalCredentialKeyId` in the sign-in logs to see whether the new credential has been used.
- Contain: delete the credential, review the actor's sign-ins, and revoke the actor's sessions if they look wrong.

### 3. High-privilege grant

- Confirm the application needs `GrantedAccess`, and that an approver signed it off.
- Treat `SelfGranted = true` as malicious until shown otherwise.
- Check what the service principal did after the grant, in `AuditLogs` and `MicrosoftGraphActivityLogs`.
- Look for a recent new credential or owner on the same application (rules 2 and 6).
- Contain: remove the permission or role, then disable the service principal if it used it.

### 4. New network or country

- Compare `Country` and `Asn` with `KnownCountries` and `KnownAsns`, and look up who owns the address.
- For a third-party application, ask the vendor whether they changed hosting.
- Check whether `CredentialKeyIds` shows a credential that is new or rarely used.
- Review what it accessed from the new address, starting with `Resources`.
- Contain: rotate the credential the sign-in used. For single-tenant applications, [Conditional Access for workload identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity) can limit addresses, with Workload ID Premium.

### 5. New sensitive resource

- Ask the owner whether a release or new integration explains it.
- Check for a permission or role granted shortly before (rules 3 and 7).
- Look at what it did there: `AZKVAuditLogs` for Key Vault, `AzureActivity` for Azure, `MicrosoftGraphActivityLogs` for Graph.
- For a managed identity, check the virtual machine, function or container it runs on for signs of compromise.
- Contain: remove its access to the resource, then rotate any secrets it read.

### 6. Owner added

- Confirm the change with an existing owner, not only the new one.
- Check what the application can do. An owner gains all of its permissions.
- Look for a credential added by the new owner afterwards (rule 2).
- Review the actor's recent sign-ins and risk.
- Contain: remove the owner, and any credential they added.

### 7. Azure role at broad scope

- Find the identity from `PrincipalId` in **Enterprise applications**, and confirm who owns it.
- Check that the actor had a reason to assign `RoleName` at `Scope`, and whether a resource group would have been enough.
- Look for an actor who recently [elevated their access](https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin) to all subscriptions.
- Review what the identity has done in `AzureActivity` since the assignment.
- Contain: remove the role assignment, then disable the service principal if it used the role.

### 8. Credential spray

- Check `CompromisedApps` first. Any name there means the attacker has a working credential.
- Look up the address, and ask whether it is a new build agent or server of the client's.
- Work out where the secrets came from. If `TargetedApps` share a repository, key vault or vendor, treat that source as breached.
- Error `7000222` means a secret was real but has expired, so check whether newer secrets leaked with it.
- Contain: disable the applications in `CompromisedApps`, then rotate secrets on every targeted application.

### 9. Brute force, then sign-in

- Ask the owner whether the application moved to a new host. If not, treat it as compromised.
- Match `CredentialKeyIds` to a credential in Entra, and find who holds it.
- Review what the application did from the new address, starting with `Resources`.
- Check for a new credential, owner or permission since the sign-in (rules 2, 3 and 6).
- Contain: disable the service principal and rotate the credential.

### 10. Sign-in from a malicious address

- Treat `Outcome = Signed in` as a compromise until shown otherwise. `Bad credential` means the attacker does not have a working one yet.
- Open the indicator from `IndicatorIds` and check its source, age and confidence.
- Check whether the address is shared hosting that the vendor also uses.
- Search every client workspace for the same address.
- Contain: disable the service principal, rotate the credential in `CredentialKeyIds`, and block the address.

### 11. Activity from a malicious address

- Read `Services` and `Actions` to see what was read or changed.
- Look for a matching sign-in. If there is none, suspect a stolen token.
- For a managed identity, investigate the resource it runs on, because the token probably came from there.
- For Key Vault, rotate every secret that was read.
- Contain: disable the service principal, or remove a managed identity's role assignments. Existing tokens can keep working until they expire.

### 12. Disabled service principal

- Find out why it was disabled. After an incident, the address may belong to the attacker.
- If `AddressHistory` shows an earlier sign-in, it is probably a job that still uses the application.
- Look for the same address signing in as other applications.
- Keep the service principal disabled until its credentials are removed.

### 13. Graph permission probing

- Ask the owner whether a new release explains the calls.
- Read `DeniedEndpoints`. Directory, role and policy resources suggest reconnaissance.
- Check `UserAgents` for scripts or tools the application does not normally use.
- Look at the requests that succeeded in `MicrosoftGraphActivityLogs`, not only the refusals.
- Contain: rotate the credential, and remove permissions the application does not need.

### 14 to 23. Rules added from the imported pack

Each rule's description lists its triage steps. In short:

- **Risky sign-in continues, new credential sign-in, credential replay:** treat as a probable compromise. Find who added the credential, remove credentials the owner does not recognise, and revoke sessions.
- **Conditional Access blocked, new network Graph activity, volume spike:** check whether the application moved hosting or a release changed its behaviour, then look at what it accessed from the new address.
- **Dormant sign-in:** confirm the owner expected the application to run. Third-party applications seen for the first time need a consent review.
- **Privileged Graph write, compromise score, suspicious user agent:** read the custom details for the change or signals, compare with the owner's release notes, and contain as in rule 3.

`workload_new_network_graph_activity` treats any `/users` call as directory reconnaissance, so it behaves close to "new network for any application that uses Graph". Exempt applications that call Graph from many networks by design.

## Differences and limits to know about

- **Threat intelligence matches need the exact address.** Rules 10 and 11 do not match address ranges, and they ignore indicators with a confidence below 50. They check new events only, so an indicator that arrives after the event does not match it.
- **An application the tenant does not have may not appear in the sign-in logs**, so a spray against unknown application ids can go unseen.
- **A successful sign-in more than a day old makes an address known** to rules 8 and 9. If an attacker got in before that, those rules do not alert on the same address and application again.
- **`AzureActivity` shows an application as an id in `Caller`.** Rule 11 treats any id there as a service principal or managed identity.

- **Risk tables use different names.** `AADRiskyServicePrincipals` holds the service principal id in `Id` and the name in `DisplayName`. `AADServicePrincipalRiskEvents` uses `ServicePrincipalId` and `ServicePrincipalDisplayName`.
- **ID Protection does not cover managed identities.** It covers [single-tenant, multi-tenant and third-party service principals](https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk). Rules 5 and 7 cover managed identities.
- **Managed identity sign-ins often have no IP address**, so rule 4 does not use them.
- **Federated credentials on an app registration are logged as a plain `Update application` event.** Rule 2 reads the changed property instead. One added to a user-assigned managed identity appears in `AzureActivity`, and `soc_azure_federated_credential_added` covers that.
- **Rule 2 knows the state of an application only from the change event.** It cannot tell whether an existing credential has expired, and it knows an application is privileged only from the watchlist.
- **Rule 7 may not see the tenant root.** Microsoft may not offer an export for tenant-level activity logs. `soc_identity_elevated_access_azure` covers the step an attacker usually needs first.
- **Rule 7 keeps assignments with no principal type**, marked `Unknown`, because some tools leave it out. Check whether it is a user.
- **Rules 4 and 5 forget after 14 days**, the longest lookback Sentinel allows. A monthly job can alert each time it runs.
- **A `CloudApplication` entity is mapped by name only.** Its `AppId` identifier may expect a Defender for Cloud Apps id rather than an Entra one, so the Entra ids are in custom details.

## Older rules that overlap

These rules cover some of the same events with less context. Enable one or the other, not both.

| This pack | Leave off |
| --- | --- |
| `workload_credential_added` | `identity_ai_service_app_credential_add` |
| `workload_privileged_grant` | `soc_identity_high_privilege_app_role` |
| `workload_rare_signin_location` | `soc_identity_spn_new_country` |
| `workload_owner_added` | `soc_identity_app_owner_added` |
| `workload_graph_permission_probing` and `workload_suspicious_user_agent` | Neither: `soc_identity_graph_directory_enumeration` and `soc_identity_graph_recon_tool` also cover users, so keep them on |

Keep `soc_azure_privileged_role_assignment` and `soc_identity_privileged_role_outside_pim` on, because they also cover users. They alert as well when a service principal gets one of the same roles.

## What has been tested

Each rule runs in CI against samples that must match and samples that must not. The queries also compile against the columns documented on Microsoft Learn, with and without the watchlist columns. The property names inside `TargetResources` and `Properties` come from published detection rules, because Microsoft does not document them fully. **Nothing has been run against a live tenant**, so test in one client workspace before you roll out.
