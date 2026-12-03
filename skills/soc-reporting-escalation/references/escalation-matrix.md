# Escalation Matrix (default - replace with your SOC / client runbook values)

## Severity -> response
| Severity | Escalate to | Channel | L1 time to escalate | L2 acknowledgement target |
|---|---|---|---|---|
| Critical | L2 on-call + SOC lead (+ IR retainer per runbook) | Phone/bridge **and** ticket + Teams | Immediately (< 15 min from detection) | 15 min |
| High | L2 queue + Teams ping | Ticket + Teams | < 30 min | 30 min |
| Medium | L2 queue if any trigger below is met | Ticket | < 60 min or end of triage | 4 h |
| Low / Info | No escalation; close or monitor | Ticket note | — | — |
MSSP: client SLAs and notification clocks override these values.

## Immediate escalation triggers (any one)
| Category | Trigger |
|---|---|
| Ransomware | Shadow copy deletion, mass encryption/renames, ransom note, recovery tampering |
| Identity | Privileged/VIP account compromise; success after MFA fatigue; AiTM/token theft; new MFA method or inbox forwarding after risky sign-in |
| Endpoint | Malware executed with C2 or persistence; credential dumping; lateral movement; DC/server affected |
| Data | Evidence of exfiltration or unauthorised bulk access to sensitive data |
| Defense evasion | EDR/AV disabled or tampered; audit logs cleared (1102); security tool uninstall |
| Spread | Same IOC/behaviour on > 1 host or > 3 users; active phishing campaign with clicks |
| Cloud | Global/privileged role assigned unexpectedly; high-privilege OAuth consent; new app credential by unexpected actor |
| Process | L1 can't reach a verdict in the time box, lacks access, or the client requests escalation |

## Escalate as "Needs More Data" (not urgent)
- Suspicious but no confirmed malicious outcome, and data needed is outside L1 access.
- Conflicting signals between tools (e.g., Defender blocked vs Falcon shows execution).

## Do not escalate (document instead)
- Confirmed false positive (state the reason + tuning suggestion).
- Commodity malware fully prevented, no execution, no persistence, single host (Benign TP / contained).
- Duplicate of an incident already with L2 (add note to the original, notify its owner).
- Authorised activity confirmed (pentest window, change ticket, IT admin task) - cite the authorisation.

## Who approves what (recommend; don't execute)
| Action | Typically approved/executed by |
|---|---|
| Isolate / contain host (MDE isolate, Falcon network contain) | L2 / IR (client approval for servers per MSSP contract) |
| Disable account, revoke sessions, reset password | L2 + IAM / client IT |
| Purge email from mailboxes | L2 / messaging team |
| Block IOC (TABL, Falcon IOC, firewall) | L2 / security engineering |
| Real Time Response / live forensics | L2 / IR |
| Client notification of a confirmed incident | L2 / SOC lead (L1 drafts) |
