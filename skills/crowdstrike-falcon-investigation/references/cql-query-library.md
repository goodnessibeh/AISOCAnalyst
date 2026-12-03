# CQL Query Library (Falcon Advanced Event Search / Next-Gen SIEM)

Set the time picker (default last 24h; 7d for prevalence). Replace `<...>`. `aid` = Falcon agent ID (unique per host). Process IDs are only unique per host, so always pair them with `aid`.

## Q1 - Process executions on a host
```cql
#event_simpleName=ProcessRollup2 ComputerName=?Host
| formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, as=TimeUTC, timezone="UTC")
| table([TimeUTC, UserName, ParentBaseFileName, ImageFileName, CommandLine, SHA256HashData, TargetProcessId, ParentProcessId], limit=1000)
| sort(TimeUTC, order=asc)
```

## Q2 - Children of a suspicious process
```cql
#event_simpleName=ProcessRollup2 aid=<AID> ParentProcessId=<TARGET_PROCESS_ID>
| formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, as=TimeUTC, timezone="UTC")
| table([TimeUTC, UserName, ImageFileName, CommandLine, SHA256HashData, TargetProcessId])
```
Repeat with each child's `TargetProcessId` to walk down the tree. To walk up, search `TargetProcessId=<ParentProcessId>`.

## Q3 - Network and DNS activity of a process
```cql
in(field="#event_simpleName", values=[DnsRequest, NetworkConnectIP4, NetworkConnectIP6])
| aid=<AID> ContextProcessId=<TARGET_PROCESS_ID>
| formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, as=TimeUTC, timezone="UTC")
| table([TimeUTC, #event_simpleName, DomainName, RemoteAddressIP4, RemoteAddressIP6, RemotePort, Protocol])
| sort(TimeUTC, order=asc)
```

## Q4 - Hash prevalence (how many hosts ran it)
```cql
#event_simpleName=ProcessRollup2 SHA256HashData=<SHA256>
| groupBy([aid, ComputerName], function=[count(as=executions), min(@timestamp, as=first_ms), collect([UserName, ImageFileName, CommandLine])])
| formatTime("%Y-%m-%d %H:%M:%S", field=first_ms, as=FirstSeenUTC, timezone="UTC")
| sort(executions, order=desc)
```
Same idea for a command-line pattern: replace the filter with `CommandLine=/<pattern>/i`.

## Q5 - Persistence on a host (autostart registry, scheduled tasks, services via sc.exe)
```cql
aid=<AID>
| in(field="#event_simpleName", values=[AsepValueUpdate, ScheduledTaskRegistered, ProcessRollup2])
| case {
    #event_simpleName=AsepValueUpdate | detail := format("%s\\%s = %s", field=[RegObjectName, RegValueName, RegStringValue]);
    #event_simpleName=ScheduledTaskRegistered | detail := format("Task %s -> %s", field=[TaskName, TaskExecCommand]);
    #event_simpleName=ProcessRollup2 ImageFileName=/\\(schtasks|sc)\.exe$/i CommandLine=/create|config/i | detail := CommandLine;
  }
| detail=*
| formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, as=TimeUTC, timezone="UTC")
| table([TimeUTC, #event_simpleName, UserName, detail])
```

## Q6 - Encoded / download-cradle PowerShell
```cql
#event_simpleName=ProcessRollup2 ImageFileName=/\\(powershell|pwsh)\.exe$/i
| CommandLine=/(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|iwr\s|iex[\s(]|net\.webclient|-w(indowstyle)?\s+h(idden)?)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=500)
```

## Q7 - Where did this user log on? (lateral movement scope)
```cql
in(field="#event_simpleName", values=[UserLogon, UserLogonFailed2])
| UserName=/^<username>$/i
| groupBy([ComputerName, #event_simpleName, LogonType, RemoteAddressIP4], function=[count(as=events), min(@timestamp, as=first_ms), max(@timestamp, as=last_ms)])
| formatTime("%Y-%m-%d %H:%M:%S", field=first_ms, as=FirstUTC, timezone="UTC")
| formatTime("%Y-%m-%d %H:%M:%S", field=last_ms, as=LastUTC, timezone="UTC")
```
LogonType: 2 interactive, 3 network, 7 unlock, 10 RDP, 11 cached.

## Q8 - IOC sweep (domain or IP)
```cql
in(field="#event_simpleName", values=[DnsRequest, NetworkConnectIP4])
| DomainName=/<domain\.com>$/i or RemoteAddressIP4=<IP>
| groupBy([aid, ComputerName, #event_simpleName], function=[count(as=hits), min(@timestamp, as=first_ms), collect([DomainName, RemoteAddressIP4, RemotePort])])
```

## Q9 - Repeated detections (dedup), if detection events are searchable
```cql
#event_simpleName=/DetectionSummaryEvent$/
| groupBy([ComputerName, DetectName, SHA256String], function=[count(as=detections), min(@timestamp, as=first_ms), max(@timestamp, as=last_ms)])
| detections > 1
| sort(detections, order=desc)
```
Detection field names vary by data source (`DetectName`/`Name`, `SHA256String`/`Sha256`). If empty, dedup in the Falcon Alerts list with FQL (`device.hostname:'<HOST>'`) and in XSOAR.

## Q10 - Process + its network connections (join)
```cql
#event_simpleName=NetworkConnectIP4 aid=<AID> RemoteAddressIP4!=/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/
| join(query={#event_simpleName=ProcessRollup2 aid=<AID>}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ImageFileName, CommandLine, UserName])
| groupBy([ImageFileName, RemoteAddressIP4, RemotePort], function=[count(as=connections), collect([CommandLine])])
| sort(connections, order=desc)
```
If `join()` is slow or limited, use the process ID from Q1 with Q3 instead.

## Q11 - Brute force on a host (failed logons)
```cql
#event_simpleName=UserLogonFailed2 ComputerName=?Host
| groupBy([UserName, RemoteAddressIP4, LogonType], function=[count(as=failures)])
| failures > 10
| sort(failures, order=desc)
```

## Q12 - LOLBins with network or decode arguments
```cql
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(certutil|mshta|regsvr32|rundll32|bitsadmin|wmic|msiexec|installutil|regasm|regsvcs|msbuild|cmstp|esentutl|expand|hh)\.exe$/i
| CommandLine=/(http|ftp|\\\\|-urlcache|-decode|-encode|scrobj|javascript:|vbscript:)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=500)
```

## Q13 - Office / browser / PDF reader spawning shells (initial access)
```cql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook|onenote|msedge|chrome|firefox|acrord32)\.exe$/i
| ImageFileName=/\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=500)
```

## Q14 - Ransomware precursors
```cql
#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|bcdedit.*(recoveryenabled|bootstatuspolicy)|wbadmin.*delete\s+catalog|cipher(\.exe)?\s+\/w)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```
Any result: **ESCALATE IMMEDIATELY**.

## Q15 - Host context (external IP, OS)
```cql
#event_simpleName=OsVersionInfo ComputerName=?Host
| groupBy([aid, ComputerName], function=[selectLast([@timestamp, aip, LocalAddressIP4, ProductName])])
```

## Legacy Event Search (SPL-style, older tenants only)
```spl
event_simpleName=ProcessRollup2 ComputerName=<HOST>
| table _time ComputerName UserName ImageFileName CommandLine SHA256HashData
```
