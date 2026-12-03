---
name: entra-defender-investigation
description: Investigate Microsoft Entra ID and Microsoft Defender XDR incidents - risky sign-ins, impossible travel, MFA fatigue, password spray, Conditional Access, risky users, role/OAuth/app-credential changes, Defender for Endpoint malware and process alerts, phishing and Safe Links clicks, inbox/forwarding rules (BEC), MDI identity alerts, lateral movement, ransomware precursors and Defender alert deduplication - with Sentinel and advanced hunting KQL. Use for any identity, Microsoft 365, email or Defender endpoint incident.
---

# Entra ID & Defender XDR Investigation

Sources: Microsoft Learn (SigninLogs, AADNonInteractiveUserSignInLogs, EntraIdSignInEvents, EntraIdSpnSignInEvents, AuditLogs, AADUserRiskEvents, AlertInfo, AlertEvidence, Device*, Email*, UrlClickEvents, Identity*, CloudAppEvents; Defender alert-grading playbooks). KQL language help: `kql-sentinel-specialist`.

## Load the right reference
| Situation | Open |
|---|---|
| Identity alert: sign-in, MFA, spray, risky user, role/OAuth/app credential, MFA method change | `references/entra-id-playbook.md` (playbooks, field lists, error codes) + `references/entra-kql-library.md` (E1-E14) |
| Defender alert: endpoint malware/process, phishing/email, inbox rules, MDI, lateral movement, ransomware | `references/defender-xdr-playbook.md` (playbooks, verdict values, actions) + `references/defender-kql-library.md` (D1-D15) |
| Email -> click -> sign-in -> mailbox (BEC chain) | Both playbooks, in that order |

## 1. Console and table facts (get these right every time)
| Item | Sentinel / Log Analytics | Defender advanced hunting |
|---|---|---|
| Time column | `TimeGenerated` | `Timestamp` (30-day retention) |
| Entra sign-ins | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | `EntraIdSignInEvents` (deprecated name: `AADSignInEventsBeta`) |
| SPN / managed identity sign-ins | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` | `EntraIdSpnSignInEvents` |
| Result | `ResultType` string, `"0"` = success | `ErrorCode` int, `0` = success |
| Location | `LocationDetails.countryOrRegion` (dynamic) | `Country`, `City` |
| User key | `UserPrincipalName` | `AccountUpn` / `AccountObjectId` |
| Directory changes | `AuditLogs` | `CloudAppEvents` (partial) |
| Alerts | `SecurityAlert` | `AlertInfo` + `AlertEvidence` on `AlertId` |
`EntraIdSignInEvents` needs Entra ID P2. Defender-only tables (`AlertEvidence`, `Email*`, `Identity*`, `UrlClickEvents`) exist in Sentinel only if streamed by the Defender XDR connector.

## 2. Ten error codes that decide most identity triage
`0` success · `50126` bad password · `50053` locked / malicious IP · `50034` user not found · `50057` disabled · `50074`/`50076` MFA required (**password was correct**) · `500121` MFA denied/failed · `53003` blocked by Conditional Access (**password was correct**) · `50140` KMSI interrupt (benign) · `50055` password expired. Full table in `references/entra-id-playbook.md`.
**Rule:** a correct password (success, 50074, 50076, 500121, 53003) from an unfamiliar IP = credential compromise even if MFA/CA stopped the sign-in. Escalate and recommend a password reset + session revocation.

## 3. Fast triage map
| Alert | First 3 queries | Escalate if |
|---|---|---|
| Impossible / atypical travel | E1, E2, E6 | Unmanaged device + new country + hosting/VPN ASN, or any post-login change (MFA method, inbox rule, consent) |
| MFA fatigue | E3, E1, E7 | Success after >=3 denials |
| Password spray / brute force | E4/E5, E14, follow-up success query | Any success or "password correct" code from attacker IP |
| Risky user / leaked creds | E9, E1, E6 | High risk, `leakedCredentials`, `anomalousToken`, `tokenIssuerAnomaly` |
| Role assignment | E10, E1 (actor), E6 | Privileged role, unexpected actor, outside change window |
| OAuth consent / app credential | E8, E11 | High-privilege scopes, unverified/new app, risky actor |
| Malware / suspicious file | D2, D4, D5, D6, D8 | Executed + network/persistence, or >1 device |
| Suspicious PowerShell / LOLBin | D4, D6, D7 | Office/browser parent, download cradle, encoded payload, remote-exec parent |
| Phishing email | D9, D10, D11 | Any click-through, credential page, attachment executed, ZAP failed |
| Inbox / forwarding rule | D12, E1 | External forward, delete/move finance keywords, uncommon ISP |
| MDI recon / credential theft | D3, D13 | DCSync, pass-the-hash/ticket, Golden Ticket: **immediately** |
| Ransomware precursors | D14, D5, D13 | Always: **ESCALATE IMMEDIATELY** |

## 4. Deduplication (do before deep dive)
- Defender groups alerts into incidents, but repeated alerts still occur: run **D1** (same title + entity, last 7 days) and **D3** (all alerts on the entity).
- One phishing campaign = one case with N recipients (D10), not N incidents.
- One hash on many devices = one outbreak case (D5). Escalate it.
- Also run the XSOAR duplicate query (xsoar-incident-search-dedup) on the same entity.

## 5. Correlation hand-offs
| Need | Go to |
|---|---|
| Same host in CrowdStrike (mixed EDR estate) | crowdstrike-falcon-investigation (pivot on hostname, then `aid`) |
| Firewall/proxy/VPN evidence for an IP or user | splunk-spl-investigation (Network_Traffic, Web, Authentication) |
| How bad is it / what to dig into next / write-up / L2 message | threat-assessment-reporting |
| Field or table doesn't exist / need the official doc | log-validation-researcher |

## 6. Output rules
- For each query, state the console (Sentinel or Defender), the time window, and the placeholders to replace.
- Translate codes for the reader (e.g., "ResultType 50074 = password correct, MFA was required").
- Never state that a remediation happened unless the analyst's data shows it (e.g., AIR action "Quarantined", EmailPostDeliveryEvents ZAP "Success").
- L1 recommends; IAM/L2/IR executes: revoke sessions, reset password, disable user, isolate device, purge email, block indicator, remove rule/consent/credential. Name the approver.
