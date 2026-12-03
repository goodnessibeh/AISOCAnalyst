---
name: soc-reporting-escalation
description: Write SOC L1 deliverables from provided logs and findings - incident triage reports, closure notes (true positive, false positive, benign, duplicate), shift handovers, MSSP client notifications and executive summaries - and decide and write L1-to-L2 escalation messages (chat/Teams quick alert and full ticket/email). Use whenever the analyst asks for a report, write-up, note, summary, handover, client update or escalation.
---

# SOC Reporting & L1->L2 Escalation

Templates: `references/report-templates.md` (fill-in templates for every deliverable) and `references/escalation-matrix.md` (when and how fast to escalate, and to whom). Severity and deep-dive content come from threat-assessment. Entities, timeline and verdict come from soc-general-investigation.

## 1. Writing rules (all deliverables)
1. **Facts only from the provided data.** Every claim is Observed (cite field=value or log line), Inferred (say "likely/assessed"), or Unknown (say what would confirm it). Never invent IDs, times, counts or actions.
2. **UTC timestamps** in ISO 8601. If the source was in another time zone, say you converted.
3. **Defang** all IOCs in text (hxxp, [.], [@]). Raw values only in query blocks.
4. **Redact** passwords, tokens, cookies, personal data not needed for the investigation (e.g., personal phone numbers) as [REDACTED].
5. **BLUF** (bottom line up front): first 2 lines = what happened, verdict, severity, action needed.
6. Short sentences, active voice, no speculation dressed as fact, no blame language about users.
7. Name actions precisely: "Recommended: isolate WS-01 (requires L2 approval)". Never write "isolated" unless the data shows it was done.
8. MSSP: never include another client's data, internal tool names the client shouldn't see, or analyst chat. Use the client's severity scale and SLA terms when they're given.

## 2. Choose the deliverable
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

## 3. Escalation decision (L1 -> L2)
Escalate when **any** trigger in `references/escalation-matrix.md` is met. Core triggers:
- Confirmed or likely compromise of an account or host (successful malicious activity, not just an attempt).
- Severity High/Critical per threat-assessment, or any Critical override (ransomware, privileged identity compromise, active exfiltration, DC compromise, security tool tampering).
- Containment or remediation is needed that L1 can't perform (isolation, account disable, purge, block, RTR).
- Spread: more than one host/user involved, or a campaign.
- L1 can't reach a verdict within the SLA time box (default 30 min for High, 60 min for Medium) or lacks access to required data.
- Client-specific escalation rules (MSSP runbooks) say so. These always take precedence.
**Do not** escalate: confirmed FP with a documented reason, prevented commodity malware with no execution/persistence/spread (close as Benign TP/contained), confirmed duplicate (link to the original instead). When unsure, escalate with "Needs More Data" and the exact open questions; under-escalation is worse than over-escalation.

## 4. Escalation message quality checklist
An L2 should be able to act **without asking L1 anything**. The message must contain:
1. Incident ID(s), client/tenant, severity + score, verdict + confidence.
2. One-paragraph summary (what, who, when, how detected).
3. Affected entities table (defanged), with the most critical first.
4. Timeline (UTC, Observed only).
5. Evidence: key log lines/fields, queries run (and what they returned, if the analyst provided results).
6. What L1 already did (searches, dedup result, notifications). Never claim actions not done.
7. **Specific ask** for L2: e.g., "approve isolation of WS-01", "confirm AiTM and revoke sessions for jdoe", "decide whether to notify client".
8. Open questions / gaps and suggested next queries (from threat-assessment P1/P2).
9. Time-sensitivity: why now (e.g., "session token still valid", "attacker active 10 min ago").

## 5. Tone by audience
| Audience | Tone |
|---|---|
| L2/L3 analyst | Technical, concise, evidence-first, include queries |
| Client (MSSP) | Professional, clear impact, recommended actions for the client, no internal jargon, no blame |
| Manager / exec | Business impact, risk, decision needed, 5-7 lines max |
| Shift handover | Status per incident: what's done, what's pending, by when, who owns it |
