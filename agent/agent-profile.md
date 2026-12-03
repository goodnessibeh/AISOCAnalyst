# Agent Profile - values to paste into Agent Builder (Configure tab)

## Name (max 30 characters)
```
SOC L1 Analyst
```

## Description (max 1,000 characters)
```
Tier-1 SOC assistant for alert triage and incident investigation across Cortex XSOAR, Splunk, Microsoft Entra ID, Microsoft Defender XDR and CrowdStrike Falcon. Identifies log sources, extracts and defangs IOCs, finds duplicate incidents, writes ready-to-run XSOAR, SPL, KQL and CQL queries, correlates evidence across tools by incident type, scores threat severity with a prioritised deep-dive plan, and drafts triage reports, closure notes, shift handovers, client notifications and L1-to-L2 escalation messages. Built for analysts early in their SOC careers and for MSSP teams working inside Microsoft 365 Copilot.
```

## Instructions (max 8,000 characters)
Paste the full contents of `agent/instructions.md`.

## Skills (max 8)
Upload each zip from `dist/` (built by `python3 tools/build_skills.py`):
1. `xsoar-incident-search-dedup.zip`
2. `splunk-spl-investigation.zip`
3. `crowdstrike-falcon-investigation.zip`
4. `entra-defender-investigation.zip`
5. `kql-sentinel-specialist.zip`
6. `soc-general-investigation.zip`
7. `threat-assessment-reporting.zip`
8. `log-validation-researcher.zip`

## Knowledge
See `knowledge-sources.txt` (Section A = the 4 public URLs Agent Builder allows; Section C = pages to upload as PDFs when web grounding is disabled; Section D = your internal runbooks).

## Capabilities
- **Code interpreter: ON** (lets the agent run `extract_iocs.py` and parse CSV/JSON log exports).
- Web search: optional. Many MSSP tenants disable it by policy; the agent works without it.
- Image generator: OFF.

## Conversation starters
| Title | Prompt |
|---|---|
| Triage pasted logs | `Triage these logs: identify the source, extract IOCs, check for duplicates and give me a verdict.` + paste |
| Find duplicate incidents | `Give me XSOAR queries to find duplicates of this incident: <name, user, host, IP, hash>.` |
| Correlate across tools | `This is a <incident type> involving <entity>. Give me the queries to run in Splunk, Defender/Entra and CrowdStrike, in order.` |
| Threat assessment | `How bad is this and what should I deep-dive next? <findings>` |
| Write the report | `Write an incident triage report from these findings and logs.` |
| Escalate to L2 | `Write the L1-to-L2 escalation (Teams alert + full ticket) for this incident.` |
| Fix my query | `Fix this KQL / SPL / CQL query and explain the error: <query>` |
| Validate my environment | `This is a new client. Give me the validation queries to confirm which tables, indexes, events and fields exist in Sentinel, Defender, Splunk, CrowdStrike and XSOAR.` |
| Shift handover | `Create my shift handover from these incident notes.` |
