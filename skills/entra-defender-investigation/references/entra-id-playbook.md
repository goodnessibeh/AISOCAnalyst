
# Entra ID Investigation

Sources: Microsoft Learn - SigninLogs, AADNonInteractiveUserSignInLogs, EntraIdSignInEvents (advanced hunting), AuditLogs, risk detections; Sentinel data lake sample queries. For KQL syntax help use `kql-sentinel-specialist`. Query library: `references/entra-kql-library.md` (same skill folder).

## 1. Where the data lives
| Data | Sentinel / Log Analytics | Defender advanced hunting |
|---|---|---|
| Interactive sign-ins | `SigninLogs` | `EntraIdSignInEvents` (interactive + non-interactive; needs Entra ID P2) |
| Non-interactive (token refresh, apps) | `AADNonInteractiveUserSignInLogs` | `EntraIdSignInEvents` |
| Service principal / managed identity sign-ins | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` | `EntraIdSpnSignInEvents` |
| Directory changes (roles, apps, users, MFA methods) | `AuditLogs` | `CloudAppEvents` (partial) |
| Risk | `AADUserRiskEvents`, `AADRiskyUsers`, `AADRiskyServicePrincipals` | - |
| Sign-ins seen by Defender for Cloud Apps / MDI | - | `IdentityLogonEvents` |
`AADSignInEventsBeta` / `AADSpnSignInEventsBeta` are deprecated and replaced by `EntraIdSignInEvents` / `EntraIdSpnSignInEvents`. Always write new queries against the EntraId* tables.

## 2. Key fields
SigninLogs (Sentinel): `TimeGenerated`, `UserPrincipalName`, `UserId`, `IPAddress`, `LocationDetails` (dynamic: `countryOrRegion`, `city`), `AppDisplayName`, `ResourceDisplayName`, `ClientAppUsed`, `UserAgent`, `ResultType` (**string**, "0" = success), `ResultDescription`, `ConditionalAccessStatus` (success / failure / notApplied), `ConditionalAccessPolicies`, `AuthenticationRequirement`, `MfaDetail`, `AuthenticationDetails`, `DeviceDetail` (dynamic: `displayName`, `operatingSystem`, `isCompliant`, `isManaged`, `trustType`), `RiskLevelDuringSignIn`, `RiskLevelAggregated`, `RiskState`, `RiskEventTypes_V2`, `CorrelationId`, `UniqueTokenIdentifier`, `SessionId`, `IsInteractive`, `NetworkLocationDetails`, `AutonomousSystemNumber`.

EntraIdSignInEvents (Defender): `Timestamp`, `AccountUpn`, `AccountObjectId`, `IPAddress`, `Country`, `City`, `Application`, `ApplicationId`, `ResourceDisplayName`, `ErrorCode` (**int**, 0 = success), `LogonType`, `ClientAppUsed`, `UserAgent`, `ConditionalAccessStatus` (0 applied, 1 failed, 2 not applied), `AuthenticationRequirement`, `RiskLevelDuringSignIn`, `RiskLevelAggregated` (0 not set, 1 none, 10 low, 50 medium, 100 high), `RiskState` (0 none, 1 confirmed safe, 2 remediated, 3 dismissed, 4 at risk, 5 confirmed compromised), `RiskEventTypes`, `IsManaged`, `IsCompliant`, `DeviceName`, `EntraIdDeviceId`, `SessionId`, `CorrelationId`, `UniqueTokenId`, `GatewayJA4`, `IsSignInThroughGlobalSecureAccess`.

AuditLogs: `TimeGenerated`, `OperationName`, `Category`, `Result`, `InitiatedBy` (dynamic: `user.userPrincipalName`, `user.ipAddress`, `app.displayName`), `TargetResources` (dynamic array: `userPrincipalName`, `displayName`, `id`, `modifiedProperties`), `CorrelationId`, `AdditionalDetails`.

## 3. Sign-in error codes L1 must know
| Code | Meaning | Triage note |
|---|---|---|
| 0 | Success | Check what happened after it |
| 50126 | Invalid username or password | Bulk across users = spray; bulk on one user = brute force |
| 50053 | Account locked (Smart Lockout) or malicious IP block | Attack in progress or user error |
| 50055 | Password expired | Usually benign |
| 50057 | Account disabled | Attempts on disabled accounts are suspicious |
| 50034 | User does not exist in tenant | Enumeration / spray with bad user list |
| 50074 / 50076 | Strong auth (MFA) required | Password was correct. Stage before MFA |
| 50079 | User must register MFA | Watch for attacker registering MFA |
| 500121 | MFA failed / denied / timed out | Many in a row = MFA fatigue |
| 50140 | "Keep me signed in" interrupt | Benign by itself |
| 50158 | External security challenge not satisfied | Third-party MFA |
| 53003 | Blocked by Conditional Access | Policy worked; check why (location, device, legacy auth) |
| 530032 | Blocked by security defaults / security policy | Similar to 53003 |
| 70043 / 70044 | Session expired (sign-in frequency) | Usually benign |
| 90072 | Account from external tenant not in this tenant | Guest/B2B mistake or probing |
| 7000218 | Client assertion / secret missing (app) | App misconfiguration |
Look up any other code at https://login.microsoftonline.com/error.

Key pattern: **password correct** (50074/50076/500121/53003 or success) from an unknown IP means the credential is compromised even if MFA or CA blocked the sign-in. Escalate and recommend a password reset.

## 4. Playbooks by alert type
### 4.1 Impossible travel / atypical travel / unfamiliar sign-in properties
1. Pull 7 days of the user's sign-ins (library E1). Note normal countries, IPs, ASNs, devices, apps.
2. For the flagged sign-in: success or failure? Was MFA satisfied (`AuthenticationRequirement`, `MfaDetail`)? Device managed/compliant? Same `SessionId` reused from two countries (token theft)?
3. Check whether the IP is corporate VPN/egress, cloud proxy, mobile carrier, or hosting/VPS/anonymiser (ASN).
4. Check post-sign-in activity: AuditLogs by this user (E6), MFA method changes (E7), inbox rules (Defender skill), OAuth consents (E8), file downloads (CloudAppEvents).
5. Verdict: **Benign** if VPN or known travel with managed device and expected app; **Suspicious** if unmanaged device + new country + hosting ASN + new MFA method or inbox rule.

### 4.2 MFA fatigue / push spam
Several `500121` results within minutes, then a success (E3). A success after a burst of denials is **compromise until proven otherwise**: escalate immediately, recommend session revocation + password reset (L2/IAM action).

### 4.3 Password spray / brute force
- Spray: one IP (or ASN) with many `UserPrincipalName` values, mostly 50126/50053/50034 (E4).
- Brute force: one user, many failures from few IPs (E5).
- Any **success** from the attacking IP = compromised account: escalate.
- Note `ClientAppUsed` = legacy protocols (IMAP, POP3, SMTP, "Authenticated SMTP", "Exchange ActiveSync", "Other clients") because they bypass MFA. Recommend a CA block on legacy auth if it isn't already in place.

### 4.4 Risky user / leaked credentials / Entra ID Protection alert
Query `AADUserRiskEvents` (E9) for `RiskEventType`, `RiskLevel`, `DetectionTimingType`, `IpAddress`, `Source`. Risk types: `unlikelyTravel`, `anonymizedIPAddress`, `maliciousIPAddress`, `unfamiliarFeatures`, `malwareInfectedIPAddress`, `suspiciousIPAddress`, `leakedCredentials`, `investigationsThreatIntelligence`, `passwordSpray`, `tokenIssuerAnomaly`, `anomalousToken`, `suspiciousInboxForwarding`, `mcasSuspiciousInboxManipulationRules`, `suspiciousBrowser`, `adminConfirmedUserCompromised`. `leakedCredentials` or `anomalousToken` with high risk needs escalation.

### 4.5 Privileged role assignment
AuditLogs `OperationName` in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)") (E10). Escalate if: the actor is unexpected, the role is Global Administrator / Privileged Role Administrator / Security Administrator / Exchange Administrator / Application Administrator, it happened outside change windows, or the actor's sign-in was risky.

### 4.6 OAuth consent / illicit consent grant
AuditLogs `Consent to application`, `Add OAuth2PermissionGrant`, `Add app role assignment to service principal`, `Add service principal`. Red flags: high-privilege scopes (`Mail.Read`, `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `offline_access`, `Directory.ReadWrite.All`), unverified publisher, app created recently, consent by a user right after a risky sign-in.

### 4.7 App / service principal credential added
AuditLogs `Update application - Certificates and secrets management`, `Add service principal credentials`. Escalate if done by an unusual actor or on a highly-privileged app. This is a common persistence technique (T1098.001).

### 4.8 MFA method registered / changed
AuditLogs `User registered security info`, `User changed default security info`, `Admin registered security info`, `User deleted security info`. New method from new country/IP shortly after a risky sign-in = attacker persistence (T1098.005).

## 5. Correlate with other sources
| Question | Where |
|---|---|
| Did the user click a phishing link before the sign-in? | Defender `UrlClickEvents`, `EmailEvents` (references/defender-xdr-playbook.md) |
| Did the device show malware/infostealer? | Defender `AlertInfo`/`DeviceProcessEvents`; CrowdStrike detections (crowdstrike-falcon-investigation) |
| Is the IP seen elsewhere (VPN, firewall, other users)? | Splunk Network_Traffic / proxy; `SigninLogs` by IP |
| Is there an existing XSOAR incident for this user/IP? | xsoar-incident-search-dedup |
| Was the session used for mailbox/file activity? | `CloudAppEvents`, `OfficeActivity` |

## 6. MITRE mapping (common)
T1078.004 Valid Accounts: Cloud Accounts · T1110.001/.003 Password Guessing / Spraying · T1621 MFA Request Generation · T1539 Steal Web Session Cookie · T1550.001 Application Access Token · T1098.001/.003/.005 Account Manipulation (credentials / roles / device registration) · T1528 Steal Application Access Token · T1556.006 Modify Authentication Process: MFA.

## 7. Recommended actions (L1 recommends; IAM/L2 executes)
Revoke sessions (`Revoke-MgUserSignInSession` / portal "Revoke sessions"), reset password, require MFA re-registration, confirm user compromised in ID Protection, disable account (high-confidence compromise), remove malicious MFA methods / OAuth grants / app credentials, block IP via CA named location. State who approves each.
