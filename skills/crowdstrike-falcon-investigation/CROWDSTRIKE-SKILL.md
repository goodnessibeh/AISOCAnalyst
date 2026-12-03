---
name: crowdstrike-falcon-investigation
description: Triage CrowdStrike Falcon endpoint detections/alerts and hunt Falcon telemetry with CrowdStrike Query Language (CQL) in Advanced Event Search / Next-Gen SIEM / LogScale - process trees, network and DNS activity, file writes, persistence, logons, hash prevalence and duplicate detections - plus FQL console/API filters. Use for any CrowdStrike alert, Falcon telemetry question, or CQL query.
---

# CrowdStrike Falcon Investigation

Sources: LogScale documentation "CrowdStrike Query Language (CQL) - Query Language Syntax" and Falcon telemetry tutorial package (`#event_simpleName=ProcessRollup2`). Falcon console docs are behind tenant login: field names below are the standard Falcon sensor schema; tell the analyst to confirm any field that returns empty. Query library: `references/cql-query-library.md`.

## 1. Where to query
| Console area | Language | Use |
|---|---|---|
| Next-Gen SIEM > Advanced event search (Falcon Insight / NG-SIEM / LogScale) | **CQL** | All telemetry hunting (default for this skill) |
| Legacy Investigate > Event search (older tenants) | Splunk-like SPL | Only if the analyst says they're on legacy search |
| Endpoint detections / Alerts lists, Host management, API filters | **FQL** (`field:'value'+field:'value'`) | Filtering detections and hosts |
| Splunk (Falcon data forwarded) | SPL | Use splunk-spl-investigation, queries C1/C2 |

## 2. CQL essentials
Pipeline language: each step's result feeds the next.
| Element | Syntax |
|---|---|
| Event filter (tag) | `#event_simpleName=ProcessRollup2` |
| Field equals / not | `aid=abc123`, `UserName!="SYSTEM"` |
| Case-insensitive match | `ImageFileName=/\\powershell\.exe$/i` |
| Regex | `CommandLine=/-enc(odedcommand)?\s/i` |
| Wildcard | `ComputerName=*WS-01*` |
| Several values | `in(field="#event_simpleName", values=[ProcessRollup2, SyntheticProcessRollup2])` |
| Logic | `and`, `or`, `not`, parentheses |
| Assign | `newField := lower(UserName)` |
| Comparison | `RemotePort>=1024` |
| Aggregate | `groupBy([aid, ComputerName], function=[count(), collect([CommandLine])])` |
| Distinct count | `count(UserName, distinct=true)` |
| Output | `table([@timestamp, ComputerName, UserName, CommandLine], limit=1000)` / `select([...])` |
| Sort / top | `sort(@timestamp, order=asc)`, `head(50)` |
| Conditional | `case { RemotePort=443 | svc:="https"; * | svc:="other" }` |
| Time display | `formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, as=TimeUTC, timezone="UTC")` |
| Comment | `// note` |
| User parameter | `ComputerName=?Host` (prompts the analyst) |
Time range is set by the search time picker (e.g., last 24h) or relative tokens like `-24h`, `-7d`. `@timestamp` is epoch **milliseconds**. `ProcessStartTime` / `ContextTimeStamp` are epoch **seconds** (use `*1000` before `formatTime`).

## 3. Core event types (event_simpleName) and key fields
| Event | Meaning | Key fields |
|---|---|---|
| `ProcessRollup2` / `SyntheticProcessRollup2` | Process started | `aid`, `ComputerName`, `UserName`, `UserSid`, `ImageFileName`, `FileName`, `CommandLine`, `SHA256HashData`, `MD5HashData`, `TargetProcessId`, `ParentProcessId`, `ParentBaseFileName`, `RawProcessId` |
| `DnsRequest` | DNS lookup | `DomainName`, `ContextProcessId`, `aid` |
| `NetworkConnectIP4` / `NetworkConnectIP6` | Outbound connection | `RemoteAddressIP4`, `RemotePort`, `LocalAddressIP4`, `LocalPort`, `Protocol`, `ContextProcessId` |
| `NetworkListenIP4` | Listening port | `LocalPort`, `ContextProcessId` |
| `UserLogon` / `UserLogonFailed2` | Logon / failure | `UserName`, `UserSid`, `LogonType`, `LogonDomain`, `RemoteAddressIP4` |
| `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten` | File dropped | `TargetFileName`, `ContextProcessId` |
| `AsepValueUpdate`, `RegGenericValueUpdate` | Registry (autostart) | `RegObjectName`, `RegValueName`, `RegStringValue` |
| `ScheduledTaskRegistered` | Scheduled task | `TaskName`, `TaskExecCommand`, `TaskAuthor` |
| `OsVersionInfo`, `AgentOnline` | Host context | `aid`, `ComputerName`, `aip` (external IP), `LocalAddressIP4` |
**Process linking:** child events carry `ContextProcessId`, which equals the parent's `ProcessRollup2.TargetProcessId` on the same `aid`. Child process `ParentProcessId` = parent's `TargetProcessId`. Always join on **aid + process ID** (IDs are only unique per host). Mark any field that returns empty in the tenant as "confirm in schema".

## 4. Detection triage workflow
1. **Read the detection**: severity (Informational/Low/Medium/High/Critical; API numeric 10/30/50/70/90), tactic & technique, pattern/description, **action taken** (process killed, file quarantined, operation blocked, or "detect only"), host (`aid`, hostname, OS, last seen, containment status), user, file path, hash, command line, parent and grandparent.
2. **Process tree**: open it in the console; for telemetry run Q2 (children) and Q3 (network/DNS by the process).
3. **Prevented vs not**: blocked/killed with no child activity and no persistence = usually Benign TP / contained. Close after checking Q5 (persistence) and Q4 (prevalence).
4. **Prevalence**: hash or command line on other hosts (Q4). 1 host = targeted/unique; many = outbreak or legitimate software (check signer/path).
5. **Scope user**: other hosts the user logged on to (Q7) and the user's Entra sign-ins (entra-defender-investigation).
6. **Dedup**: same detection name + host/hash in the last 7 days (Q9), and the XSOAR duplicate query.
7. **Verdict & escalation** (section 6).

Known noisy/benign sources to rule out before escalating (document the reason): software deployment/RMM tools, IT admin scripts, vulnerability scanners, developer tools (compilers, `node`, `python`), security tools, pentest/red-team activity (confirm with the authorised schedule).

## 5. FQL quick filters (console lists / API)
FQL joins conditions with `+` (AND) and `,` (OR inside a field), strings in single quotes.
```fql
status:'new'+severity_name:'High'
device.hostname:'<HOST>'
behaviors.sha256:'<SHA256>'
max_severity_displayname:['High','Critical']+status:'new'
first_behavior:>='2026-12-01T00:00:00Z'
```
Field names differ between the legacy Detections API and the newer Alerts API (`product:'epp'`, `severity_name`, `hostname`). Tell the analyst to use the console's filter builder if a field is rejected.

## 6. Escalate to L2 when
- Detection was **not** prevented (detect-only) and the process executed with follow-on activity (network, file drops, child processes).
- Credential theft (LSASS access, Mimikatz-like patterns), lateral movement (PsExec/WMI/WinRM to other hosts), ransomware behaviour (shadow copy deletion, mass file modification). **ESCALATE IMMEDIATELY**.
- The same hash/behaviour appears on multiple hosts.
- Persistence was created.
- Host is a server, domain controller or VIP device.
- Containment needed: L1 **recommends** network containment and names the approver; L2/IR performs it (and Real Time Response).

## 7. MITRE quick map
T1059.001 PowerShell · T1059.003 cmd · T1204.002 malicious file · T1218 signed binary proxy (rundll32, regsvr32, mshta) · T1003.001 LSASS memory · T1021.002 SMB/admin shares · T1047 WMI · T1053.005 scheduled task · T1547.001 Run keys · T1071 C2 over app protocol · T1105 ingress tool transfer · T1490 inhibit recovery · T1486 data encrypted for impact.

## 8. Output rules
Label CQL code blocks `cql` and FQL blocks `fql`. State the time range to set in the picker. Replace placeholders with the analyst's values when given; otherwise mark `<HOST>`, `<AID>`, `<SHA256>`. For each query add "Suspicious if:".
