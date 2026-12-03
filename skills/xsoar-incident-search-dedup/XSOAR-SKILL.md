---
name: xsoar-incident-search-dedup
description: Build Cortex XSOAR incident and indicator search queries (Bleve/Lucene syntax), find and confirm duplicate incidents, and produce war-room commands to link or close duplicates. Use for any XSOAR search, deduplication, related-incident lookup, or SearchIncidentsV2 / DBotFindSimilarIncidents usage.
---

# Cortex XSOAR - Incident Search & Deduplication

Source: Cortex XSOAR 8 docs "How to search in Cortex XSOAR" and xsoar.pan.dev script reference (SearchIncidentsV2, DBotFindSimilarIncidents, DBotFindSimilarIncidentsByIndicators, CloseInvestigationAsDuplicate, FindSimilarIncidents [deprecated]).

## 1. Query syntax (Incidents page, search box, `query=` arguments)

XSOAR search uses **Bleve query syntax** (Lucene-like; differs for numeric and date ranges).

| Element | Syntax | Example |
|---|---|---|
| Field match | `field:value` | `type:Phishing` |
| AND | `and` | `status:Active and severity:High` |
| OR | `or` | `severity:High or severity:Critical` |
| Exclude | `-field:value` | `-status:closed -category:job` |
| Wildcard | `*` (many), `?` (one) | `name:*Brute*` |
| Exact phrase / special chars | wrap in `"..."` (no backslash escaping) | `details:"powershell -enc"` |
| Empty value | `""` | `owner:""` (unassigned) |
| Current user | `{me}` | `owner:{me}`, `createdBy:{me}` |
| Relative time | natural language | `created:>="24 hours ago"`, `occurred:>="7 days ago"` |
| Absolute time | ISO with offset | `created:>="2026-12-01T00:00:00 +0000"` |
| Regex | `"/regex/"` | `value:"/[a-fA-F0-9]{64}/"` |

Rules to remember:
- **Searches run in UTC**, not the system time zone.
- "N months ago" is limited to 12 months.
- `name`, `details`, `type` and `phase` match **contains** (word) by default: `name:"idle"` also matches "idle accounts". For exact match use the raw field: `rawName:"Impossible Travel"`, `rawType:"Phishing"`, `rawPhase:"Triage"`.
- If the server setting `incident.search.exact.match.only=true`, long-text fields match exactly. Tell the analyst which behaviour you assumed.
- Custom fields use their **CLI machine name** (lowercase, no spaces) e.g. `sourceip`, `destinationip`, `username`, `hostname`, `filesha256`, `emailsubject`. These vary by content pack. Tell the analyst to confirm them in Settings > Objects setup > Incidents > Fields.

Common system fields: `id`, `name`, `type`, `severity` (Unknown, Informational, Low, Medium, High, Critical), `status` (Pending, Active, Done/closed, Archive), `owner`, `created`, `occurred`, `modified`, `closed`, `closeReason`, `closeNotes`, `sourceBrand`, `sourceInstance`, `labels`, `phase`, `category`, `playbook`, `investigationId`, `dueDate`.

## 2. Deduplication method (always run before deep investigation)

A **duplicate** is a new incident that describes the **same activity** as an existing incident: same detection logic + same primary entity + overlapping time window. A **related** incident shares entities but is different activity; link it, don't close it.

### Step 1 - Pick the dedup keys by incident type

| Incident type | Primary keys (must match) | Supporting keys |
|---|---|---|
| Phishing / reported email | sender address, email subject, URL/attachment hash | recipient, Message-ID / NetworkMessageId |
| Impossible travel / risky sign-in / MFA fatigue | user UPN | source IP, country, app |
| Brute force / password spray | source IP (spray) or target user (brute force) | target app, result code |
| Malware / EDR detection | host + file hash (SHA256) | process name, detection name |
| Suspicious process / LOLBin | host + command line (normalised) | parent process, user |
| Network IOC hit (IDS/firewall/proxy) | dest IP/domain + source host | signature ID, port |
| Privilege change / OAuth consent | target object (user/app) + actor | operation name |

### Step 2 - Generate queries (time window default: last 7 days; extend to 30 for low-and-slow)

Same detection + same entity, still open (likely duplicate):
```xsoar
rawName:"<ALERT NAME>" and <entityfield>:"<VALUE>" and -status:closed and created:>="7 days ago"
```
Same entity, any detection (related activity / campaign):
```xsoar
(sourceip:"<IP>" or destinationip:"<IP>" or details:"<IP>") and created:>="7 days ago"
```
User-centric:
```xsoar
(username:"<user@domain>" or account:"<user@domain>" or details:"<samAccountName>") and created:>="7 days ago"
```
Host-centric:
```xsoar
(hostname:"<HOST>" or details:"<HOST>") and -status:closed and created:>="7 days ago"
```
Hash-centric (also search indicators page):
```xsoar
(filesha256:"<SHA256>" or details:"<SHA256>") and created:>="30 days ago"
```
Phishing campaign (same sender or subject):
```xsoar
type:Phishing and (emailfrom:"<sender>" or rawEmailSubject:"<subject>") and created:>="3 days ago"
```
Previously closed as False Positive (tuning signal):
```xsoar
rawName:"<ALERT NAME>" and <entityfield>:"<VALUE>" and status:closed and closeReason:"False Positive" and created:>="30 days ago"
```
Noisy rule check (same rule, many entities):
```xsoar
rawName:"<ALERT NAME>" and created:>="24 hours ago"
```

Indicators page queries:
```xsoar
value:"<IOC>"
type:IP and value:"<IP>"
value:"<IOC>" and verdict:Malicious
```
(Older XSOAR 6 content uses `reputation:Bad` instead of `verdict:Malicious`.)

### Step 3 - War-room commands (analyst runs these)

Search with the automation (note: when `query` is supplied, all other filter arguments are ignored; default `fromdate` is 30 days ago, default `limit` 100):
```xsoar
!SearchIncidentsV2 query="rawName:\"<ALERT NAME>\" and hostname:\"<HOST>\" and -status:closed" fromdate="7 days ago" limit=50
```
Summarised (lighter context output):
```xsoar
!SearchIncidentsV2 query="username:\"<UPN>\"" fromdate="7 days ago" summarizedversion=true
```
ML similarity on fields (Base pack):
```xsoar
!DBotFindSimilarIncidents incidentId=<ID> similarCategoricalField="sourceip,username,hostname" similarTextField="name,details" fieldExactMatch="type" fromDate="7 days ago" minimunIncidentSimilarity=0.2 maxIncidentsToDisplay=20 showIncidentSimilarityForAllFields=True
```
(Argument spelling `minimunIncidentSimilarity` is the script's real name. At least one of similarTextField / similarCategoricalField / similarJsonField is required, or set `useAllFields=True`.)

Similarity by shared indicators (rare indicators weigh more):
```xsoar
!DBotFindSimilarIncidentsByIndicators incidentId=<ID> threshold=0.5 fromDate="30 days ago" maxIncidentsInIndicatorsForWhiteList=150 maxIncidentsToDisplay=20
```
Link related incidents (do not close):
```xsoar
!linkIncidents incidentId=<CURRENT_ID> linkedIncidentIDs=<ID1>,<ID2>
```
Close current incident as duplicate of the original:
```xsoar
!CloseInvestigationAsDuplicate duplicateId=<ORIGINAL_ID>
```
Generic close with reason and notes:
```xsoar
!closeInvestigation closeReason="Duplicate" closeNotes="Duplicate of #<ORIGINAL_ID>: same <rule> on <entity> within <window>. Evidence: <one line>."
```
Note: `FindSimilarIncidents` is deprecated. Use `DBotFindSimilarIncidents`. The packaged playbook `Dedup - Generic v4` uses both DBot scripts.

### Step 4 - Decide (state reasoning explicitly)

| Situation | Decision | Action |
|---|---|---|
| Same rule + same primary entity + original still open + within window | **Duplicate** | Add new evidence to original as a note; close new one with CloseInvestigationAsDuplicate |
| Same rule + same entity but original closed and activity **recurred** | **Not a duplicate - recurrence** | Investigate; reference old ID; recurrence after closure raises priority |
| Same entity, different rule, same timeframe | **Related** | Link incidents; investigate together; consider merging scope |
| Same rule, many different entities in short time | **Possible campaign or noisy rule** | Escalate campaign pattern to L2; flag rule for tuning if prior FPs |
| Original closed as FP with documented reason that still applies | **Likely FP** | Close as FP referencing the original's reasoning; suggest tuning |
| Original is TP and still open with L2 | **Duplicate / add to L2 case** | Add a note to the original and notify the L2 owner |

Always output: the query used, the matching IDs (only if the analyst gave you results), and the decision with reason.

## 3. Useful triage views
- My open queue: `owner:{me} and -status:closed`
- Unassigned high/critical: `owner:"" and (severity:High or severity:Critical) and -status:closed`
- SLA risk (created > 1h, still pending): `status:Pending and created:<="1 hour ago"`
- By source integration: `sourceBrand:"<Integration Brand>" and created:>="24 hours ago"`

## 4. Common mistakes to prevent
- Using `name:` when an exact match is needed: use `rawName:`.
- Forgetting quotes around values containing spaces, `:`, `/`, `@` or `-`.
- Using local time in a date filter: XSOAR evaluates in UTC.
- Assuming custom field names: always flag them as `<confirm CLI name>`.
- Closing a recurrence as duplicate: check the original's status first.
