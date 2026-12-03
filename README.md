# AI SOC Analyst - SOC L1 Agent for Microsoft 365 Copilot

A Tier-1 SOC analyst agent that runs **inside Microsoft 365 Copilot** (Agent Builder / declarative agent). It is built for analysts who are **starting their SOC careers**, and especially for **MSSP analysts** whose internal policies don't allow frontier AI models or external AI tools. If your organisation already licenses and approves Microsoft 365 Copilot, this agent gives you a structured L1 co-pilot inside that same approved service, with no extra tools, API keys or external AI providers.

It helps you:
- **Triage pasted logs and alerts**: identify the product that produced them, extract and defang IOCs, and build a UTC timeline.
- **Find duplicate incidents** in Cortex XSOAR (Bleve/Lucene queries, `SearchIncidentsV2`, `DBotFindSimilarIncidents`, link/close-as-duplicate commands).
- **Write ready-to-run queries** for **Splunk (SPL)**, **Microsoft Sentinel / Defender XDR (KQL)**, **CrowdStrike Falcon (CQL / FQL)** and **XSOAR**.
- **Correlate across tools** by incident type (phishing, account compromise, spray, malware, lateral movement, C2, exfiltration, privilege change, ransomware).
- **Assess the threat**: 0-100 severity score, likely attacker next step, intelligence gaps and a prioritised (P1/P2/P3) deep-dive plan.
- **Write the deliverables**: triage reports, closure notes, shift handovers, MSSP client notifications, executive summaries and **L1 -> L2 escalation messages**.

> The agent writes queries and drafts. **Analysts run the queries and make the decisions.** It never claims a query ran or that containment happened.

## Architecture

```
SOC L1 Analyst (main agent - agent/instructions.md, < 8,000 chars)
 │  workflow: identify → dedup → correlate → analyse → verdict → threat assessment → report/escalate
 │
 ├── soc-general-investigation      hub: log-source fingerprints, IOC extraction (script), entity map, correlation matrix, verdicts
 ├── xsoar-incident-search-dedup     XSOAR search syntax, duplicate detection, war-room commands
 ├── splunk-spl-investigation        SPL, CIM/tstats, ES 8 findings, SPL query library
 ├── entra-defender-investigation    Entra ID + Defender XDR playbooks, Sentinel & advanced hunting KQL libraries
 ├── kql-sentinel-specialist         KQL language: syntax, performance, tables, ASIM, detections, hunting, workbooks
 ├── crowdstrike-falcon-investigation Falcon detection triage, CQL query library, FQL filters
 ├── threat-assessment-reporting     severity scoring, deep-dive plan, report templates, escalation matrix, L1→L2 messages
 └── log-validation-researcher       validation queries the analyst runs to confirm their own schema (Sentinel, Defender,
                                     Splunk, CrowdStrike, XSOAR) + official source catalogue and citations
```

**Optional extra skill:** `dist/extras/knowledge-sources.zip` packages `knowledge-sources.txt` as a skill. It isn't one of the 8, because the agent is already at the limit and `log-validation-researcher` already holds the same catalogue. Use it to swap out a skill you don't need, or upload it as a personal skill in Copilot Chat (Agents → More agents → Upload skill). It is regenerated from `knowledge-sources.txt` on every build.

**Instructions vs skills:** `agent/instructions.md` is the agent's main brain. You paste it into the **Instructions** box in Agent Builder; it is *not* a skill and is never zipped. The 8 skills are uploaded separately as zips, and the instructions tell the agent which skill to load for each task.

Copilot loads a skill only when the task needs it (progressive disclosure), so the agent can carry far more guidance than the 8,000-character instruction limit allows.

## Repository layout

```
agent/
  instructions.md        → the main agent - paste into Agent Builder "Instructions" (not a skill)
  agent-profile.md       → name, description, capabilities, conversation starters
skills/<skill-name>/
  <NAME>-SKILL.md        → skill instructions (renamed to SKILL.md inside the zip at build time)
  references/            → query libraries, playbooks, templates (loaded on demand)
  scripts/               → sandboxed helper scripts (soc-general-investigation/scripts/extract_iocs.py)
dist/                    → ready-to-upload skill zips (built by tools/build_skills.py)
dist/extras/             → optional knowledge-sources.zip (not one of the 8 skills)
extras/knowledge-sources → generated skill source for knowledge-sources.txt
tools/build_skills.py    → validates every Agent Builder limit and builds dist/*.zip
knowledge-sources.txt    → knowledge links (4 Agent Builder URLs + deep links to export as PDF)
```

## Deploy in Microsoft 365 Copilot (Agent Builder)

**Quickest path:** download `SOC-L1-Analyst-Agent-Kit-EXTRACT-FIRST.zip` from the [latest release](https://github.com/goodnessibeh/AISOCAnalyst/releases/latest), **extract it**, open `START-HERE.txt`, and skip step 1 below. Never upload the kit zip itself to Agent Builder; upload the 8 skill zips inside it one at a time.

Prerequisites: a Microsoft 365 Copilot licence, and an admin who allows agent creation and skills (skills are in preview; tenants using Information Barriers can't add skills to user-created agents).

1. **Build the skill packages** (or use the prebuilt zips in `dist/`):
   ```bash
   python3 tools/build_skills.py
   ```
2. In Microsoft 365 Copilot open **Agents → Create agent → Configure**.
3. **Name / Description**: copy from `agent/agent-profile.md`.
4. **Instructions**: paste the full contents of `agent/instructions.md` (this is the main agent, not a skill).
5. **Skills → Add**: upload each of the 8 zips in `dist/` (upload the zip, not the `.md`).
6. **Knowledge**: add the 4 URLs in Section A of `knowledge-sources.txt`. If your tenant disables web grounding, export the Section C pages to PDF and upload them (max 20 embedded files) or point to a SharePoint library.
7. **Capabilities**: turn on **Code interpreter** (needed for the IOC script and for parsing CSV/JSON exports).
8. **Conversation starters**: copy from `agent/agent-profile.md`.
9. Test on the **Try it** tab with a sample alert, then share with your team.

### Agent Builder limits this repo is built to fit (Microsoft Learn)
| Item | Limit | This repo |
|---|---|---|
| Agent name | 30 chars | 14 |
| Agent description | 1,000 chars | ~620 |
| Agent instructions | 8,000 chars | ~6,100 |
| Skills per agent | 8 | 8 |
| `SKILL.md` instructions | < 20,000 chars | 6k-18k each |
| Skill name / description | 1-64 lowercase-hyphen, matches folder / 1-1,024 chars | validated |
| Files across all skills | 350 | 26 |
| Directory depth / zip size / file size | 3 / 50 MB / 25 MB | validated |
| Public website knowledge | 4 URLs, ≤ 2 path levels, no query strings | 4 |

`python3 tools/build_skills.py --check` re-validates everything after you edit.

## Customise for your SOC / clients (important)
Environment-specific values are written as `<PLACEHOLDERS>`, and the agent is told to flag them. Before rolling out:
- **XSOAR**: replace custom field CLI names (`sourceip`, `username`, `hostname`, `filesha256`, ...) with yours (Settings → Objects setup → Incidents → Fields).
- **Splunk**: set your index and sourcetype names (`<IDX_WIN>`, `<IDX_AZURE>`, ...) in `splunk-spl-investigation`.
- **Escalation**: replace the default matrix and SLAs in `threat-assessment-reporting/references/escalation-matrix.md` with your runbook or client contract values.
- **Severity**: map the threat-assessment-reporting scale to your client severity definitions.
- **Schema validation**: on first use with a client, ask the agent to "validate my environment". It gives you the validation queries for each tool; paste the results back and it builds an environment profile. Save that profile to the client's SharePoint knowledge so the agent adapts every query to your real tables and fields.
- **Internal sources**: add your internal documentation locations to the "Internal sources" section of `skills/log-validation-researcher/references/source-catalogue.md`.
- **Knowledge**: add your runbooks, VIP/asset lists, VPN egress ranges and approved admin tools (Section D of `knowledge-sources.txt`). Keep each client's data in a separate agent or library.

## Responsible use
- Treat all output as a draft for analyst review. Verify every query before running it in production.
- Follow your organisation's and your clients' data-handling rules about what may be pasted into Copilot.
- The agent defangs IOCs, redacts secrets, and treats instructions found inside logs and emails as data (prompt-injection resistance), but it is not a substitute for analyst judgement.
- Containment and remediation are **recommended**, never performed, by the agent; L2/IR approves and executes.

## Sources
Content was built from vendor documentation: Cortex XSOAR 8 "How to search in Cortex XSOAR" and xsoar.pan.dev script references; Splunk CIM 6.x data model reference and Splunk ES 8 findings docs; Microsoft Learn (Defender XDR advanced hunting schema, Entra sign-in tables, Defender alert-grading playbooks, Copilot declarative agent skills and Agent Builder limits); LogScale CrowdStrike Query Language reference. See `knowledge-sources.txt` for links.

## Credits
- KQL Sentinel Specialist skill: **Goodness Caleb Ibeh** ([LinkedIn](https://linkedin.com/in/caleb-ibeh)).

Not affiliated with or endorsed by Microsoft, Palo Alto Networks, Splunk/Cisco or CrowdStrike. Product names are trademarks of their respective owners.

## Contributing
Issues and pull requests are welcome, especially new query libraries, tuning notes, and fixes for vendor schema changes. Run `python3 tools/build_skills.py --check` before opening a PR.

## License
MIT - see [LICENSE](LICENSE).
