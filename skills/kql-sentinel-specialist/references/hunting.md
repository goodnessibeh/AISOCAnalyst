# Threat Hunting Patterns

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Threat Hunting Patterns

### Methodology: Hypothesis-Driven Hunting

1. **Form hypothesis** — Based on threat intel, MITRE ATT&CK, or anomaly
2. **Identify data sources** — Which tables have the evidence?
3. **Write query** — KQL to find indicators
4. **Analyze results** — Triage findings, pivot on entities
5. **Document** — Record findings, create detection rule if validated

### Key Hunting Queries

```kql
// Rare process execution (baseline deviation)
let baseline = 7d;
let hunting_period = 1d;
let RareProcesses = DeviceProcessEvents
| where TimeGenerated between (ago(baseline) .. ago(hunting_period))
| summarize BaselineCount = count() by FileName
| where BaselineCount < 5;
DeviceProcessEvents
| where TimeGenerated > ago(hunting_period)
| join kind=inner (RareProcesses) on FileName
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine, AccountName

// DNS beaconing detection (periodic callbacks)
let minBeacons = 50;
DnsEvents
| where TimeGenerated > ago(24h)
| summarize
    QueryCount = count(),
    DistinctHours = dcount(bin(TimeGenerated, 1h)),
    TimeDiffs = make_list(TimeGenerated)
  by Name, ClientIP
| where QueryCount > minBeacons and DistinctHours > 12
// High query count with consistent hourly presence = potential beaconing

// PowerShell download cradle variants
DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any (
    "Net.WebClient", "DownloadString", "DownloadFile",
    "Invoke-WebRequest", "IWR", "wget", "curl",
    "Start-BitsTransfer", "Invoke-RestMethod",
    "Net.Http.HttpClient", "WebRequest"
  )
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine

// Living-off-the-land binaries (LOLBins)
let LOLBins = dynamic([
    "certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
    "wmic.exe", "cmstp.exe", "msconfig.exe", "msiexec.exe",
    "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe",
    "csc.exe", "vbc.exe", "jsc.exe", "wscript.exe", "cscript.exe",
    "bitsadmin.exe", "certoc.exe", "desktopimgdownldr.exe",
    "esentutl.exe", "expand.exe", "extrac32.exe", "findstr.exe",
    "hh.exe", "ie4uinit.exe", "makecab.exe", "replace.exe",
    "xwizard.exe"
]);
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName in~ (LOLBins)
| where ProcessCommandLine has_any ("http", "ftp", "\\\\", "-decode", "-encode", "-urlcache")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine

// Lateral movement via RDP
DeviceLogonEvents
| where TimeGenerated > ago(24h)
| where LogonType == "RemoteInteractive"
| summarize
    RDPTargets = dcount(DeviceName),
    TargetList = make_set(DeviceName),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by AccountName, RemoteIP
| where RDPTargets > 3  // Single account RDP to 3+ machines

// Large file staging (potential exfiltration prep)
DeviceFileEvents
| where TimeGenerated > ago(24h)
| where ActionType == "FileCreated"
| where FolderPath has_any ("\\Temp\\", "\\tmp\\", "\\Downloads\\", "\\Public\\")
| where FileName has_any (".zip", ".rar", ".7z", ".tar", ".gz")
| project TimeGenerated, DeviceName, FileName, FolderPath, FileSize, InitiatingProcessFileName
```
