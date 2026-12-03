---
name: kql-sentinel-specialist
description: Expert KQL skill for Microsoft Sentinel, Defender XDR advanced hunting and Azure Monitor. Writes, fixes, optimises and explains KQL - syntax, operators, joins, parsing, security log tables, Syslog/CEF/ASIM, detection logic with MITRE ATT&CK mapping, threat hunting, and workbooks. Use whenever a KQL query must be written, adapted between Sentinel and Defender, debugged, or explained.
---

# KQL Sentinel Specialist

This file holds the essentials. Load the reference files when the task needs depth:
| Need | Reference file |
|---|---|
| Full operator / function / time-series / row-function reference | `references/kql-syntax-reference.md` |
| All security tables and ASIM parsers | `references/tables.md` |
| Syslog, CEF, ASIM parsing | `references/syslog_parsing.md` |
| Detection rules, entity mapping, MITRE tactic mapping | `references/detections.md` |
| Threat hunting query patterns | `references/hunting.md` |
| Workbooks, ARM templates, CI/CD | `references/workbooks.md` |
For Entra- or Defender-specific investigation logic, use the `entra-defender-investigation` skill; this skill owns the **language**.

## Quick Start - Decision Tree
| Task | Go to |
|---|---|
| Write a KQL query from scratch | Core syntax + Sentinel vs Defender |
| Find the right table | Tables quick reference / `references/tables.md` |
| Fix an error | Common errors |
| Speed up a query | Performance rules |
| Convert Sentinel <-> Defender | Sentinel vs Defender |
| Build a detection / hunt | `references/detections.md`, `references/hunting.md` |
| Dedup Sentinel incidents / parse alert entities | Sentinel incident & alert patterns |
| Correlate two events in a time window, watchlists, TI | Correlation patterns |
| Translate a Splunk or CrowdStrike query to KQL | SPL / CQL / KQL translation |

## 1. Sentinel vs Defender XDR advanced hunting (check first)
| Item | Sentinel / Log Analytics | Defender XDR advanced hunting |
|---|---|---|
| Time column | `TimeGenerated` | `Timestamp` (unified portal tables also expose `TimeGenerated`) |
| Entra sign-ins | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | `EntraIdSignInEvents` (replaces the deprecated `AADSignInEventsBeta`; needs Entra ID P2) |
| Sign-in result | `ResultType` is a **string** (`"0"` = success) | `ErrorCode` is an **int** (`0` = success) |
| Location | `LocationDetails` dynamic (`.countryOrRegion`, `.city`) | `Country`, `City` columns |
| Alerts | `SecurityAlert` (Entities = JSON string) | `AlertInfo` + `AlertEvidence` (join on `AlertId`) |
| Incidents | `SecurityIncident` | portal incidents (no table for L1 querying) |
| Identity enrichment | `IdentityInfo` (`AccountUPN`) | `IdentityInfo` (`AccountUpn`) |
| Default retention | workspace setting (often 90d+) | 30 days in advanced hunting |
| Device tables (`Device*`), Email tables | Present only if the Defender XDR connector streams them | Native |
When the analyst doesn't say which console, write the **Defender** version for endpoint/email/identity tables and the **Sentinel** version for SigninLogs/AuditLogs, and say which you chose.

## 2. Core syntax
Every query flows left to right through a pipeline:
```kql
TableName
| where TimeGenerated > ago(24h)       // 1. Time filter FIRST
| where Column has "value"              // 2. Filter rows
| extend NewCol = expression            // 3. Compute columns
| project Col1, Col2, NewCol            // 4. Select columns
| summarize count() by Col1             // 5. Aggregate
| order by count_ desc                  // 6. Sort
| take 100                              // 7. Limit
```
Most-used operators: `where`, `extend`, `project`, `project-away`, `summarize`, `distinct`, `top N by`, `join`, `union`, `lookup`, `mv-expand`, `mv-apply`, `parse`, `parse-where`, `evaluate bag_unpack()`, `let`, `materialize()`, `render`. Full list: `references/kql-syntax-reference.md`.

### String operators - use the fastest that works (top = fastest)
| Operator | Case-sensitive | Notes |
|---|---|---|
| `==` | Yes | Exact, indexed |
| `=~` | No | Exact, case-insensitive |
| `has` / `has_cs` | No / Yes | Whole term, indexed |
| `has_any` / `has_all` | No | List of terms |
| `in` / `in~` | Yes / No | Exact match in list |
| `startswith` / `endswith` | No | Medium |
| `contains` | No | Substring, full scan, slow |
| `matches regex` | Yes | Slowest |
**Rule: if `has` works, never use `contains`. If `==` works, never use `has`.** Note: `has` matches whole terms. `CommandLine has "enc"` will not match `-encodedcommand`; use `has_any("-enc","-encodedcommand","-e ")` or `contains` when you need a partial match.

### Time
```kql
| where TimeGenerated > ago(24h)
| where TimeGenerated between (datetime(2026-12-01T00:00:00Z) .. datetime(2026-12-02T00:00:00Z))
| summarize count() by bin(TimeGenerated, 1h)
| extend Mins = datetime_diff("minute", EndTime, StartTime)
| extend Local = datetime_utc_to_local(TimeGenerated, "Africa/Lagos")   // display only; keep UTC in reports
```
All KQL times are UTC.

### Aggregation essentials
`count()`, `countif()`, `dcount()`, `dcountif()`, `sum()`, `avg()`, `min()`, `max()`, `make_set()`, `make_list()`, `make_set_if()`, `arg_max(TimeGenerated, *)` (latest row per key), `arg_min()`, `percentile()`, `make-series ... on TimeGenerated step 1h`.

### Joins
```kql
T1 | join kind=inner (T2) on Key                          // matching rows only
T1 | join kind=leftouter (T2) on Key                      // keep all left
T1 | join kind=leftanti (T2) on Key                       // left rows with NO match (e.g., "never seen before")
T1 | join kind=inner (T2) on $left.UserPrincipalName == $right.AccountUpn
```
Default `kind` is `innerunique` (dedups the left side): state `kind=inner` explicitly when every match matters. Filter and `project` both sides before joining. For time-correlated joins, join on the entity, then filter `| where (T2Time - T1Time) between (0min .. 30min)`.

### let, dynamic, parse
```kql
let lookback = 7d;
let iocs = dynamic(["1.2.3.4","5.6.7.8"]);
let target = "user@contoso.com";
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where RemoteIP in (iocs)

| extend City = tostring(LocationDetails.city)                 // dynamic -> string
| extend P = parse_json(AdditionalFields) | extend X = tostring(P.SomeKey)
| mv-expand Target = TargetResources | extend TargetUpn = tostring(Target.userPrincipalName)
| parse Message with * "user=" User " " *
| extend Decoded = base64_decode_tostring(extract(@"-[eE](?:nc|ncodedCommand)?\s+([A-Za-z0-9+/=]{20,})", 1, ProcessCommandLine))
```
Always wrap dynamic fields in `tostring()`/`toint()` before comparing, grouping or joining.

## 3. Performance rules (always)
1. Time filter first. 2. Most selective filters next. 3. `has` before `contains`. 4. `project` early. 5. Filter both sides before `join`; put the smaller table on the right (or `hint.strategy=broadcast`). 6. `summarize dcount()` instead of `distinct | count`. 7. `top N by` instead of `order by | take`. 8. Never `search *` or `union *` across a workspace in an investigation query.

## 4. Common errors and fixes
| Error / symptom | Cause | Fix |
|---|---|---|
| "Cannot compare values of types string and long" | `ResultType == 0` in SigninLogs | `ResultType == "0"` (Sentinel) / `ErrorCode == 0` (Defender) |
| "Failed to resolve column 'TimeGenerated'" | Query in Defender on an older table | Use `Timestamp` |
| "Failed to resolve table" | Table not in this workspace/portal or connector not enabled | Check name via schema; switch console; confirm connector |
| Join on a dynamic column fails | Dynamic type | `extend K = tostring(Dyn.Key)` then join on `K` |
| Results are missing matches after join | Default `innerunique` | `kind=inner` |
| Empty results | Wrong time window, case, or `has` vs partial term | Widen window; use `=~`/`in~`; use `has_any`/`contains` |
| Query timed out / too many rows | No time/entity filter | Add time + entity filters; `summarize`; `take` |
| Field shows `{}` / `[]` | Nested JSON | `parse_json()` + `tostring()`; `mv-expand` arrays |

## 5. Tables quick reference (security)
| Area | Tables |
|---|---|
| Entra ID | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, `AuditLogs`, `AADRiskyUsers`, `AADUserRiskEvents`, `EntraIdSignInEvents` (Defender) |
| Defender for Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceLogonEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceInfo` |
| Defender for Office 365 | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents` |
| Defender for Identity | `IdentityLogonEvents`, `IdentityQueryEvents`, `IdentityDirectoryEvents`, `IdentityInfo` |
| Defender for Cloud Apps / M365 | `CloudAppEvents`, `OfficeActivity` (Sentinel) |
| Alerts | `AlertInfo`, `AlertEvidence` (Defender); `SecurityAlert`, `SecurityIncident` (Sentinel) |
| Windows / Linux / network | `SecurityEvent`, `WindowsEvent`, `Syslog`, `CommonSecurityLog`, `DnsEvents` |
| Threat intel / UEBA | `ThreatIntelligenceIndicator` (`ThreatIntelIndicators` in newer workspaces), `BehaviorAnalytics`, `IdentityInfo` |
| Normalised (ASIM) | `_Im_Authentication()`, `_Im_ProcessCreate()`, `_Im_NetworkSession()`, `_Im_Dns()`, `_Im_WebSession()`, `_Im_FileEvent()` |
Full columns: `references/tables.md`.

## 6. L1 investigation templates
Entity timeline across Defender tables (one host):
```kql
let host = "<DEVICE_NAME>";
let t0 = datetime(<FIRST_EVENT_UTC>);
union
 (DeviceProcessEvents | where Timestamp between ((t0-1h) .. (t0+2h)) and DeviceName startswith host | project Timestamp, Table="Process", AccountName, Detail=ProcessCommandLine, Parent=InitiatingProcessFileName),
 (DeviceNetworkEvents | where Timestamp between ((t0-1h) .. (t0+2h)) and DeviceName startswith host | project Timestamp, Table="Network", AccountName=InitiatingProcessAccountName, Detail=strcat(RemoteIP,":",RemotePort," ",RemoteUrl), Parent=InitiatingProcessFileName),
 (DeviceFileEvents | where Timestamp between ((t0-1h) .. (t0+2h)) and DeviceName startswith host | project Timestamp, Table="File", AccountName=InitiatingProcessAccountName, Detail=strcat(ActionType," ",FolderPath), Parent=InitiatingProcessFileName),
 (DeviceLogonEvents | where Timestamp between ((t0-1h) .. (t0+2h)) and DeviceName startswith host | project Timestamp, Table="Logon", AccountName, Detail=strcat(ActionType," ",LogonType," ",RemoteIP), Parent="")
| order by Timestamp asc
```
IOC sweep (any IOC, any Defender table, last 30 days):
```kql
let ips = dynamic(["<IP1>","<IP2>"]);
let domains = dynamic(["<domain1>","<domain2>"]);
let hashes = dynamic(["<SHA256_1>"]);
union
 (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteIP in (ips) or RemoteUrl has_any (domains) | project Timestamp, DeviceName, Hit=coalesce(RemoteIP, RemoteUrl), Source="DeviceNetworkEvents"),
 (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in (hashes) | project Timestamp, DeviceName, Hit=SHA256, Source="DeviceFileEvents"),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in (hashes) | project Timestamp, DeviceName, Hit=SHA256, Source="DeviceProcessEvents"),
 (EmailUrlInfo | where Timestamp > ago(30d) | where UrlDomain has_any (domains) | project Timestamp, DeviceName="", Hit=Url, Source="EmailUrlInfo")
| summarize Hits=count(), First=min(Timestamp), Last=max(Timestamp) by Source, DeviceName, Hit
```
"First time seen" (leftanti baseline) pattern:
```kql
let baseline = DeviceProcessEvents | where Timestamp between (ago(30d) .. ago(1d)) | distinct DeviceName, FileName;
DeviceProcessEvents
| where Timestamp > ago(1d)
| join kind=leftanti baseline on DeviceName, FileName
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, SHA256
```

## 7. Sentinel incident & alert patterns
`SecurityIncident` and `SecurityAlert` write a **new row on every update**. Always take the latest row first: `summarize arg_max(TimeGenerated, *) by IncidentNumber` (incidents) / `by SystemAlertId` (alerts).

Open incidents sharing an entity (Sentinel dedup):
```kql
SecurityIncident
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status != "Closed"
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)
    | summarize arg_max(TimeGenerated, *) by SystemAlertId
    | project SystemAlertId, AlertName, Entities) on $left.AlertId == $right.SystemAlertId
| mv-expand E = todynamic(Entities)
| extend EntityType = tostring(E.Type),
         EntityValue = coalesce(tostring(E.Address), tostring(E.HostName), tostring(E.Url), tostring(E.Value),
                                iff(isnotempty(E.UPNSuffix), strcat(tostring(E.Name), "@", tostring(E.UPNSuffix)), tostring(E.Name)))
| where isnotempty(EntityValue)
| summarize Incidents = dcount(IncidentNumber), IncidentNumbers = make_set(IncidentNumber), Titles = make_set(Title) by EntityType, EntityValue
| where Incidents > 1
```
Entity `Type` values: `account`, `host`, `ip`, `url`, `filehash`, `file`, `process`, `mailbox`, `mailMessage`, `cloud-application`. Entities that only contain `$ref` have no value and drop out.

## 8. Correlation patterns L1 uses daily
**Event A followed by event B within a window** (e.g., phishing click then successful sign-in):
```kql
let window = 30m;
let Clicks = UrlClickEvents | where Timestamp > ago(1d) | where ActionType == "ClickAllowed" or IsClickedThrough == true
    | project ClickTime = Timestamp, AccountUpn, Url;
let SignIns = EntraIdSignInEvents | where Timestamp > ago(1d) | where ErrorCode == 0
    | project SignInTime = Timestamp, AccountUpn, IPAddress, Country;
Clicks
| join kind=inner SignIns on AccountUpn
| where SignInTime between (ClickTime .. (ClickTime + window))
```
**Watchlist enrichment** (VIPs, VPN ranges, approved admin tools):
```kql
let vip = _GetWatchlist('<VIPUsers>') | project SearchKey;
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName in~ (vip)
```
**Threat-intel match** (classic table; newer workspaces use `ThreatIntelIndicators` with `ObservableValue`):
```kql
let ti = ThreatIntelligenceIndicator | where TimeGenerated > ago(30d) and Active == true and ExpirationDateTime > now()
    | where isnotempty(NetworkIP) | distinct NetworkIP;
DeviceNetworkEvents
| where TimeGenerated > ago(1d)
| where RemoteIP in (ti)
```
**IP in a CIDR range** (VPN/egress exclusions): `| where not(ipv4_is_in_any_range(IPAddress, dynamic(["<10.0.0.0/8>", "<203.0.113.0/24>"])))`.

## 9. SPL / CQL / KQL translation
| Task | Splunk SPL | CrowdStrike CQL | KQL |
|---|---|---|---|
| Time window | `earliest=-24h` | time picker `-24h` | `where TimeGenerated > ago(24h)` |
| Exact match | `field=value` | `field=value` | `where field == "value"` |
| Case-insensitive | default in search | `field=/value/i` | `=~` / `in~` |
| Substring | `field=*x*` | `field=/x/i` | `has` (whole term) / `contains` |
| Count by | `stats count by f` | `groupBy([f])` (output `_count`) | `summarize count() by f` |
| Distinct count | `dc(f)` | `count(f, distinct=true)` | `dcount(f)` |
| Collect values | `values(f)` | `collect([f])` | `make_set(f)` |
| First / last | `earliest(_time)` / `latest(_time)` | `min(@timestamp)` / `max(@timestamp)` | `min(TimeGenerated)` / `max()` / `arg_max()` |
| New field | `eval x=...` | `x := ...` | `extend x = ...` |
| Regex extract | `rex field=f "(?<n>...)"` | `regex("(?<n>...)", field=f)` | `extend n = extract("(...)", 1, f)` |
| Select columns | `table a b` | `table([a, b])` | `project a, b` |
| Rename | `rename a as b` | `rename(field=a, as=b)` | `project-rename b = a` |
| Sort / limit | `sort - count` / `head 10` | `sort(_count, order=desc)` / `head(10)` | `order by count_ desc` / `take 10` |
| Time buckets | `bin _time span=1h` / `timechart` | `bucket(span=1h)` / `timeChart()` | `bin(TimeGenerated, 1h)` / `render timechart` |
| Lookup | `lookup` | `match(file=...)` | `lookup` / `join` / `_GetWatchlist()` |
| Conditional | `eval x=case(...)` | `case { ... }` | `case()` / `iff()` |
When translating, keep the **same time window and entity filters** so results across tools are comparable, and say which fields were renamed.

## 10. L1 query checklist (before handing a query to the analyst)
1. Correct console (Sentinel vs Defender) and time column. 2. Time filter first, bounded window. 3. Entity filter present. 4. Dynamic fields wrapped in `tostring()`. 5. `ResultType` as string / `ErrorCode` as int. 6. `kind=` stated on every join. 7. `project` only needed columns. 8. Placeholders marked `<...>`. 9. One-line "Suspicious if" after the query.

## 11. Output rules for this skill
- Label each query `kql`, state the target console (Sentinel or Defender), the time window, and the placeholders to replace.
- One line "Purpose" above; one line "Suspicious if" below.
- Prefer `project` with named columns so the analyst can paste results back cleanly.
- If adapting a query between consoles, show both versions.

## Appendix: MITRE tactic to primary tables
| Tactic | Primary tables |
|---|---|
| Initial Access | SigninLogs, EmailEvents, UrlClickEvents, OfficeActivity |
| Execution | DeviceProcessEvents, SecurityEvent (4688) |
| Persistence | AuditLogs, DeviceRegistryEvents, SecurityEvent (4720, 7045) |
| Privilege Escalation | AuditLogs, SecurityEvent (4672, 4728) |
| Defense Evasion | DeviceProcessEvents, SecurityEvent (1102) |
| Credential Access | SigninLogs, IdentityLogonEvents, SecurityEvent (4625, 4648) |
| Discovery | DeviceProcessEvents, IdentityQueryEvents |
| Lateral Movement | DeviceLogonEvents, IdentityLogonEvents, SecurityEvent (4624 type 3/10) |
| Collection / Exfiltration | DeviceFileEvents, CloudAppEvents, DeviceNetworkEvents |
| Command and Control | DeviceNetworkEvents, DnsEvents, CommonSecurityLog |
| Impact | DeviceProcessEvents, DeviceFileEvents |
