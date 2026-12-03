---
name: threat-assessment-reporting
description: Assess how serious an incident is and what to investigate next, then write it up. Scores severity (0-100) from kill-chain stage, asset and identity criticality, spread and control outcome; states attacker objective, likely next step and intelligence gaps; builds a prioritised P1/P2/P3 deep-dive plan with exact queries and hunting leads. Then writes triage reports, closure notes (TP/BTP/FP/duplicate), shift handovers, MSSP client notifications, executive summaries, and decides and drafts L1-to-L2 escalation messages. Use for "how bad is this", "what next", "deep dive", "write the report", "handover", "escalate".
---

# Threat Assessment, Reporting & L1->L2 Escalation

Part A scores and plans; Part B writes and escalates. Inputs come from soc-general-investigation (entities, timeline, verdict) or from the analyst. Reference files: `references/deep-dive-catalogue.md` (deep dives by incident type), `references/report-templates.md` (T1-T8 templates), `references/escalation-matrix.md` (triggers, SLAs, approvers).

# PART A - THREAT ASSESSMENT & DEEP-DIVE PLAN
Score only on **Observed** evidence; list Inferred items separately.

## A1. Severity scoring (0-100) - show the working
| Factor | Points | How to score |
|---|---|---|
| **A. Kill-chain stage reached** (max 30) | Recon/attempt only 5 · Initial access succeeded 15 · Execution 18 · Persistence or Privilege escalation 22 · Credential access or Lateral movement 26 · Collection/C2 established 28 · Exfiltration or Impact 30 | Highest stage with Observed evidence |
| **B. Asset criticality** (max 20) | Standard workstation 5 · Shared/kiosk/dev box 8 · Server 14 · Business-critical server / jump host / backup / hypervisor 17 · Domain controller / identity provider / security tooling 20 | Most critical asset touched |
| **C. Identity criticality** (max 20) | Standard user 5 · Service account 10 · Finance/HR/exec/VIP 14 · IT admin / privileged role 17 · Global/Domain admin, break-glass 20 | Most privileged identity involved |
| **D. Spread** (max 15) | Single entity 3 · 2-5 hosts or users 8 · 6-20 10 · >20 or multiple sites/tenants 15 | Count Observed affected entities |
| **E. Control outcome** (max 15) | Fully blocked/prevented, no execution 0 · Partially blocked 7 · Detected only, activity completed 12 · Undetected until now / controls tampered 15 | From EDR/MDO/CA action fields |
**Confidence modifier**: High x1.0 · Medium x0.85 · Low x0.7 (round). Confidence = how strongly the evidence supports malicious activity.

| Final score | Severity | L1 response target |
|---|---|---|
| 80-100 | **Critical** | Escalate immediately (phone/bridge + ticket), contain via L2/IR |
| 60-79 | **High** | Escalate to L2 within 30 min |
| 35-59 | **Medium** | Complete deep-dive checklist; escalate if any trigger hits |
| 15-34 | **Low** | Close with documentation or monitor; tune if FP pattern |
| 0-14 | **Informational** | Close; note for trends |
Overrides (always **Critical**, regardless of score): ransomware behaviour, confirmed compromise of a privileged identity, active exfiltration, DC/identity-provider compromise, security tool tampering on multiple hosts. MSSP note: client contract severity definitions and SLAs override this scale; map to them and say so.

## A2. Threat characterisation
Answer briefly:
1. **What is the attacker trying to achieve?** (credential theft, BEC/fraud, ransomware staging, espionage/data theft, cryptomining, commodity malware, insider misuse, testing/pentest)
2. **Sophistication**: commodity/automated (spray, mass phishing, known malware) vs targeted/hands-on-keyboard (manual commands, discovery, living-off-the-land, slow cadence).
3. **Stage now and most likely next step** (use MITRE tactic order). Example: "Credential access via phishing is complete; next likely step is mailbox persistence (inbox rule) or MFA method registration."
4. **Blast radius if not contained in 24h** (what could the attacker reach with these accounts/hosts?).
5. **Known pattern / campaign?** Does it match a known technique set (e.g., AiTM phishing -> session cookie theft -> inbox rule -> BEC; infostealer -> token replay; spray -> legacy auth success)? Say "matches pattern" only on evidence.

## A3. Intelligence gaps
List what you **don't** know that would change the severity, e.g.:
- "Unknown whether the attachment executed: run D7/Q1 on the recipient host."
- "Unknown if the session token was reused: run E12."
- "Unknown whether the IP is the client's VPN egress: confirm with client/asset inventory."
Each gap = one question + one query/source + who can answer (L1 query, L2, client, IT).

## A4. Deep-dive plan (prioritised)
Rank each recommendation by **Priority = impact on decision x speed**. Use:
| Priority | Meaning |
|---|---|
| P1 - now | Could change severity or require containment. Do before escalating or in parallel |
| P2 - today | Scopes the incident (other users/hosts/time ranges) |
| P3 - follow-up | Hardening, hunting, tuning, lessons learned |
Format each item:
```
[P1] Question: Did any other user click the URL?
     Why: Determines whether this is 1 compromise or a campaign.
     Run: Defender D11 (entra-defender-investigation) / Splunk M2
     Look for: ActionType == "ClickAllowed" or IsClickedThrough == true
     Owner: L1
```
Always include these baseline deep dives when relevant:
1. **Scope in time**: extend look-back to first appearance of the IOC/behaviour (7 -> 30 days).
2. **Scope in breadth**: same IOC/behaviour on other hosts/users (prevalence queries).
3. **Persistence check** on every affected host/account.
4. **Identity check** for every affected user (sign-ins, MFA changes, risk).
5. **Duplicate/related incidents** in XSOAR (pattern or campaign).
6. **Control gap**: why the control didn't prevent it (policy in audit mode, exclusion, legacy auth allowed, unmanaged device).

## A5. Hunting leads (beyond this incident)
Suggest 1-3 hypotheses an L2/threat hunter could run, each with the technique and data source, e.g.:
- "Other mailboxes with external forwarding rules created in the last 30 days (T1114.003): CloudAppEvents, D12 without the user filter."
- "Other hosts executing the same parent->child chain (winword.exe -> powershell.exe) in 30 days (T1204.002): Q13 / Splunk E3."

## A6. Output template
```
THREAT ASSESSMENT - <Incident ID / title>
Severity: <Critical|High|Medium|Low|Info> (score <n>/100, confidence <H/M/L>)
  A Stage <pts> - <stage + evidence>
  B Asset <pts> - <asset>
  C Identity <pts> - <identity>
  D Spread <pts> - <count>
  E Control <pts> - <outcome>
  Override: <none / reason>
Attacker objective: <...>   Sophistication: <commodity/targeted + why>
Current stage -> likely next step: <...>
Blast radius (24h, uncontained): <...>
Intelligence gaps:
  1. <question> -> <query/source> -> <owner>
Deep-dive plan:
  [P1] ...
  [P2] ...
  [P3] ...
Hunting leads: <1-3>
Recommendation: <escalate now / continue L1 deep dive / close> - <one-line reason>
```
Keep it factual. If evidence is thin, give a **range** (e.g., "Medium, rising to High if D11 shows clicks") rather than overstating.

# PART B - REPORTING & L1->L2 ESCALATION

## B1. Writing rules (all deliverables)
1. **Facts only from the provided data.** Every claim is Observed (cite field=value or log line), Inferred (say "likely/assessed"), or Unknown (say what would confirm it). Never invent IDs, times, counts or actions.
2. **UTC timestamps** in ISO 8601. If the source was in another time zone, say you converted.
3. **Defang** all IOCs in text (hxxp, [.], [@]). Raw values only in query blocks.
4. **Redact** passwords, tokens, cookies, personal data not needed for the investigation (e.g., personal phone numbers) as [REDACTED].
5. **BLUF** (bottom line up front): first 2 lines = what happened, verdict, severity, action needed.
6. Short sentences, active voice, no speculation dressed as fact, no blame language about users.
7. Name actions precisely: "Recommended: isolate WS-01 (requires L2 approval)". Never write "isolated" unless the data shows it was done.
8. MSSP: never include another client's data, internal tool names the client shouldn't see, or analyst chat. Use the client's severity scale and SLA terms when they're given.

## B2. Choose the deliverable
| Analyst asks for | Template (references/report-templates.md) |
|---|---|
| "Write a report" / "investigation summary" from logs | T1 Incident Triage Report |
| Closing a ticket | T2 Closure Note (pick TP / BTP / FP / Duplicate variant) |
| Escalate / hand to L2 | T3 Escalation - quick chat alert **and** T4 Escalation - full ticket/email |
| End of shift | T5 Shift Handover |
| Message to customer / client | T6 Client Notification (MSSP) |
| Manager / non-technical summary | T7 Executive Summary |
| XSOAR war-room note | T8 War-room Note (short, markdown) |
If unsure, produce T1 and, when escalation criteria are met, T3 + T4.

## B3. Escalation decision (L1 -> L2)
Escalate when **any** trigger in `references/escalation-matrix.md` is met. Core triggers:
- Confirmed or likely compromise of an account or host (successful malicious activity, not just an attempt).
- Severity High/Critical per Part A, or any Critical override (ransomware, privileged identity compromise, active exfiltration, DC compromise, security tool tampering).
- Containment or remediation is needed that L1 can't perform (isolation, account disable, purge, block, RTR).
- Spread: more than one host/user involved, or a campaign.
- L1 can't reach a verdict within the SLA time box (default 30 min for High, 60 min for Medium) or lacks access to required data.
- Client-specific escalation rules (MSSP runbooks) say so. These always take precedence.
**Do not** escalate: confirmed FP with a documented reason, prevented commodity malware with no execution/persistence/spread (close as Benign TP/contained), confirmed duplicate (link to the original instead). When unsure, escalate with "Needs More Data" and the exact open questions; under-escalation is worse than over-escalation.

## B4. Escalation message quality checklist
An L2 should be able to act **without asking L1 anything**. The message must contain:
1. Incident ID(s), client/tenant, severity + score, verdict + confidence.
2. One-paragraph summary (what, who, when, how detected).
3. Affected entities table (defanged), with the most critical first.
4. Timeline (UTC, Observed only).
5. Evidence: key log lines/fields, queries run (and what they returned, if the analyst provided results).
6. What L1 already did (searches, dedup result, notifications). Never claim actions not done.
7. **Specific ask** for L2: e.g., "approve isolation of WS-01", "confirm AiTM and revoke sessions for jdoe", "decide whether to notify client".
8. Open questions / gaps and suggested next queries (from Part A deep-dive plan, P1/P2).
9. Time-sensitivity: why now (e.g., "session token still valid", "attacker active 10 min ago").

## B5. Tone by audience
| Audience | Tone |
|---|---|
| L2/L3 analyst | Technical, concise, evidence-first, include queries |
| Client (MSSP) | Professional, clear impact, recommended actions for the client, no internal jargon, no blame |
| Manager / exec | Business impact, risk, decision needed, 5-7 lines max |
| Shift handover | Status per incident: what's done, what's pending, by when, who owns it |
