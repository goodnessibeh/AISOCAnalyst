# Report Templates

Fill every `<...>`. Delete a line rather than inventing content for it. Write "Unknown - <what would confirm>" when data is missing.

---
## T1 - Incident Triage Report
```
INCIDENT TRIAGE REPORT
Incident: <XSOAR ID / source alert ID>        Client/Tenant: <name>
Title: <short descriptive title>
Detected: <UTC>  by <product / rule name>     Reported by: <analyst>
Severity: <Critical/High/Medium/Low/Info> (score <n>/100)   Verdict: <TP / BTP / FP / Duplicate / Needs More Data> (confidence <H/M/L>)

1. SUMMARY (BLUF)
<2-4 sentences: what happened, to whom/what, outcome, what is needed now.>

2. AFFECTED ENTITIES
| Type | Value (defanged) | Role | Source |
|------|------------------|------|--------|
| User | <upn> | <victim/actor> | <Entra SigninLogs> |
| Host | <HOST> | <...> | <CrowdStrike aid ...> |
| IP   | <1.2.3[.]4> | <attacker/egress> | <...> |
| Hash | <sha256> | <payload> | <...> |

3. TIMELINE (UTC, observed)
| Time | Source | Event | Evidence |
|------|--------|-------|----------|
| <2026-12-03T10:01:22Z> | <Falcon> | <powershell spawned by winword> | <CommandLine=...> |

4. ANALYSIS
- Detection logic: <why the alert fired>
- Findings: <numbered, each with evidence; label Inferred items>
- Duplicate check: <query run, result: none / duplicate of #id / related #ids>
- Correlation: <which sources checked and what they showed>

5. MITRE ATT&CK
| Tactic | Technique | Evidence |
|--------|-----------|----------|

6. IMPACT & SCOPE
<what is affected, what is not, what remains unknown>

7. ACTIONS
Taken by L1: <searches, dedup, notifications - only what was done>
Recommended: <numbered; mark (L2 approval) where needed>

8. OPEN QUESTIONS / NEXT QUERIES
<from the Part A intelligence gaps and deep-dive plan, P1 first>

9. IOCs (defanged)
<list by type>
```

---
## T2 - Closure Notes
**True Positive (contained)**
```
Closed - True Positive (contained). <Product> detected <behaviour> on <HOST>/<user> at <UTC>. <Control> <blocked/quarantined> it (evidence: <field=value>). No execution/persistence/spread found (checked: <queries>). IOCs: <defanged>. Follow-up: <none / L2 ticket #>.
```
**Benign True Positive**
```
Closed - Benign True Positive. Activity was real but authorised: <who/what> performed <action> under <change ticket / pentest window / IT process> (evidence: <...>). Recommend: <exclusion/tuning, scoped narrowly> - pending approval.
```
**False Positive**
```
Closed - False Positive. Rule <name> fired on <entity> because <reason the logic misfired>. Evidence it is benign: <...>. Prior similar closures: <XSOAR ids or none>. Tuning suggestion: <specific condition>.
```
**Duplicate**
```
Closed - Duplicate of #<original>. Same <rule> on <entity> within <window> (matched keys: <keys>). New evidence added to #<original>: <yes/no - what>. Original status: <open/with L2>.
```

---
## T3 - Escalation: quick chat alert (Teams/Slack, <= 6 lines)
```
🔴 ESCALATION <SEV> | #<ID> | <Client>
What: <one line - e.g., "Likely AiTM compromise of jdoe@client.com; session reused from NL + US">
Since: <first seen UTC> | Still active: <yes/no/unknown>
Key entities: <user>, <host>, <ip defanged>
Ask: <specific decision/action needed from L2>
Details: ticket #<ID> (full write-up attached)
```
(Use 🟠 for High, 🟡 for Medium "needs more data".)

---
## T4 - Escalation: full ticket / email
```
Subject: [ESCALATION][<SEV>] #<ID> - <short title> - <Client>

To: <L2 queue / on-call>    From: <L1 analyst>    Time: <UTC>

BOTTOM LINE
<2 sentences: what happened, verdict/confidence, why escalating now.>

REQUEST FOR L2
1. <decision/action, e.g., approve host isolation of WS-01>
2. <...>

SEVERITY: <SEV> (score <n>/100) - <one-line justification: stage, asset, identity, spread, control outcome>
TIME SENSITIVITY: <e.g., attacker active within last 15 min; tokens valid ~1h>

AFFECTED ENTITIES
<table as in T1>

TIMELINE (UTC, observed)
<table>

EVIDENCE
- <field=value / log line, source>
- Queries run: <name/ID> -> <result summary as provided by analyst>

WHAT L1 HAS DONE
- <dedup: no duplicates / related #ids>
- <correlation checks>
- <notifications sent>
(No containment performed by L1.)

OPEN QUESTIONS & SUGGESTED NEXT STEPS
[P1] <question> - <query/source>
[P2] ...

IOCs (defanged)
<list>
```

---
## T5 - Shift Handover
```
SHIFT HANDOVER - <date> <shift> (UTC <start>-<end>) - <analyst>
Summary: <n> alerts triaged | <n> closed (TP <n>, BTP <n>, FP <n>, Dup <n>) | <n> escalated | <n> open

OPEN / IN PROGRESS
| ID | Client | Sev | Status | Next action | Owner | Due |
|----|--------|-----|--------|-------------|-------|-----|

ESCALATED THIS SHIFT
| ID | Sev | L2 owner | Waiting on |

WATCH ITEMS
- <campaign/noisy rule/ongoing spray: what to watch, query to re-run>

TOOLING / DATA ISSUES
- <connector down, missing logs, access problems>
```

---
## T6 - Client Notification (MSSP)
```
Subject: [<Client SOC>] Security incident notification - <Severity> - Ref #<ID>

Dear <Client contact>,

Summary: On <date UTC>, our SOC detected <plain-language description> affecting <user/system>. Current status: <investigating / contained / resolved>.

What we observed:
- <fact 1>
- <fact 2>

Impact (current assessment): <what is and isn't known>

Actions taken by our SOC: <only completed actions>
Actions recommended for your team:
1. <action> - <why> - <urgency>
2. <...>

Next update: <time UTC> or sooner if the situation changes.
Contact: <SOC contact / phone>

Regards,
<name>, Security Operations
```
(Have L2/SOC lead approve before sending.)

---
## T7 - Executive Summary (<= 7 lines)
```
<Title> - <Severity> - <Status>
What happened: <one sentence, no jargon>
Business impact: <systems/people/data affected; operational effect>
Risk if no action: <one sentence>
What we've done: <one sentence>
Decision/support needed: <one sentence or "None">
Next update: <time>
```

---
## T8 - XSOAR War-room Note (markdown)
```
### L1 Triage - <UTC>
**Verdict:** <...> (<confidence>) · **Severity:** <...>
**Dedup:** `<xsoar query>` → <result>
**Key evidence:**
- <field=value>
**Next:** <closing / escalated to L2 #id / awaiting data>
```
