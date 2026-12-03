---
name: threat-assessment
description: Assess how serious an incident is and what to investigate next - score severity from impact, asset and identity criticality, kill-chain stage reached, confidence and spread; state attacker objective and likely next steps; list intelligence gaps; and recommend prioritised deep-dive investigations (with the exact query to run from the tool skills) plus hunting leads. Use after initial triage, when asked "how bad is this?", "what should I check next?", "deep dive", "threat assessment", or before escalating.
---

# Threat Assessment & Deep-Dive Planner

Inputs: the findings, entities, timeline and verdict from soc-general-investigation (or whatever the analyst provides). Output: a scored assessment + a prioritised deep-dive plan. Score only on **Observed** evidence; list Inferred items separately. Deep-dive catalogue by incident type: `references/deep-dive-catalogue.md`.

## 1. Severity scoring (0-100) - show the working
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

## 2. Threat characterisation
Answer briefly:
1. **What is the attacker trying to achieve?** (credential theft, BEC/fraud, ransomware staging, espionage/data theft, cryptomining, commodity malware, insider misuse, testing/pentest)
2. **Sophistication**: commodity/automated (spray, mass phishing, known malware) vs targeted/hands-on-keyboard (manual commands, discovery, living-off-the-land, slow cadence).
3. **Stage now and most likely next step** (use MITRE tactic order). Example: "Credential access via phishing is complete; next likely step is mailbox persistence (inbox rule) or MFA method registration."
4. **Blast radius if not contained in 24h** (what could the attacker reach with these accounts/hosts?).
5. **Known pattern / campaign?** Does it match a known technique set (e.g., AiTM phishing -> session cookie theft -> inbox rule -> BEC; infostealer -> token replay; spray -> legacy auth success)? Say "matches pattern" only on evidence.

## 3. Intelligence gaps
List what you **don't** know that would change the severity, e.g.:
- "Unknown whether the attachment executed: run D7/Q1 on the recipient host."
- "Unknown if the session token was reused: run E12."
- "Unknown whether the IP is the client's VPN egress: confirm with client/asset inventory."
Each gap = one question + one query/source + who can answer (L1 query, L2, client, IT).

## 4. Deep-dive plan (prioritised)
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

## 5. Hunting leads (beyond this incident)
Suggest 1-3 hypotheses an L2/threat hunter could run, each with the technique and data source, e.g.:
- "Other mailboxes with external forwarding rules created in the last 30 days (T1114.003): CloudAppEvents, D12 without the user filter."
- "Other hosts executing the same parent->child chain (winword.exe -> powershell.exe) in 30 days (T1204.002): Q13 / Splunk E3."

## 6. Output template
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
