# Detection Engineering

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Detection Engineering

> Full detection library with 40+ queries and MITRE mapping: see `references/detections.md`

### Rule Types

| Type | Trigger | Latency | Use Case |
|---|---|---|---|
| **Scheduled** | Runs on interval (5m–14d) | Minutes | Most detections |
| **NRT (Near Real-Time)** | Every ~1 minute | Seconds | High-priority threats |
| **Fusion** | ML correlation | Minutes | Multi-stage attacks |
| **Anomaly** | Statistical baseline | Hours | UEBA-based detections |
| **Threat Intelligence** | IOC matching | Minutes | Known bad indicators |

### Analytics Rule Structure

```json
{
  "kind": "Scheduled",
  "properties": {
    "displayName": "Brute Force Against User Account",
    "description": "Detects multiple failed sign-in attempts followed by success",
    "severity": "Medium",
    "enabled": true,
    "query": "<KQL_QUERY>",
    "queryFrequency": "PT1H",
    "queryPeriod": "PT1H",
    "triggerOperator": "GreaterThan",
    "triggerThreshold": 0,
    "suppressionDuration": "PT5H",
    "suppressionEnabled": false,
    "tactics": ["CredentialAccess"],
    "techniques": ["T1110"],
    "entityMappings": [
      {
        "entityType": "Account",
        "fieldMappings": [
          { "identifier": "FullName", "columnName": "UserPrincipalName" }
        ]
      },
      {
        "entityType": "IP",
        "fieldMappings": [
          { "identifier": "Address", "columnName": "IPAddress" }
        ]
      }
    ]
  }
}
```

### Severity & Confidence Framework

| Severity | Confidence Required | False Positive Tolerance | Example |
|---|---|---|---|
| **Informational** | Low | High | Anomalous but not malicious |
| **Low** | Low-Medium | Medium | Policy violation |
| **Medium** | Medium | Low | Suspicious activity needing triage |
| **High** | High | Very Low | Likely malicious activity |

### Entity Mapping Types

| Entity Type | Identifiers | Example Column |
|---|---|---|
| Account | FullName, Name, UPNSuffix, Sid, AadUserId | UserPrincipalName |
| Host | HostName, FullName, DnsDomain, AzureID | Computer |
| IP | Address | IPAddress |
| URL | Url | RequestUrl |
| FileHash | Algorithm, Value | SHA256 |
| File | Name, Directory | FileName |
| Process | ProcessId, CommandLine | ProcessCommandLine |
| MailMessage | Recipient, Sender, Subject | RecipientEmailAddress |
| Mailbox | MailboxPrimaryAddress | UserPrincipalName |
| CloudApplication | AppId, Name | AppDisplayName |

### Quick Detection Patterns

```kql
// Brute force: multiple failures then success
let threshold = 10;
let timeframe = 1h;
SigninLogs
| where TimeGenerated > ago(timeframe)
| summarize
    FailureCount = countif(ResultType != "0"),
    SuccessCount = countif(ResultType == "0"),
    IPAddresses = make_set(IPAddress),
    FailureTimes = make_list_if(TimeGenerated, ResultType != "0")
  by UserPrincipalName
| where FailureCount >= threshold and SuccessCount > 0

// Encoded PowerShell execution
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName =~ "powershell.exe" or FileName =~ "pwsh.exe"
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-e ")
| extend DecodedCommand = base64_decode_tostring(
    extract(@"-[eE](?:nc|ncodedCommand)?\s+([A-Za-z0-9+/=]+)", 1, ProcessCommandLine))

// Impossible travel (simplified)
let timeWindow = 60m;
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, Location = tostring(LocationDetails.city)
| serialize
| extend PrevLocation = prev(Location), PrevTime = prev(TimeGenerated), PrevUser = prev(UserPrincipalName)
| where UserPrincipalName == PrevUser
| where Location != PrevLocation
| where (TimeGenerated - PrevTime) < timeWindow
```

## Appendix: MITRE ATT&CK Tactic to Sentinel Mapping

| MITRE Tactic | Sentinel Tactic Value | Primary Tables |
|---|---|---|
| Reconnaissance | Reconnaissance | AzureActivity, AzureDiagnostics |
| Resource Development | ResourceDevelopment | ThreatIntelligenceIndicator |
| Initial Access | InitialAccess | SigninLogs, EmailEvents, OfficeActivity |
| Execution | Execution | DeviceProcessEvents, SecurityEvent (4688) |
| Persistence | Persistence | AuditLogs, DeviceRegistryEvents, SecurityEvent (4720, 7045) |
| Privilege Escalation | PrivilegeEscalation | SecurityEvent (4672, 4728), AuditLogs |
| Defense Evasion | DefenseEvasion | SecurityEvent (1102), DeviceProcessEvents |
| Credential Access | CredentialAccess | SigninLogs, SecurityEvent (4625, 4648), IdentityLogonEvents |
| Discovery | Discovery | DeviceProcessEvents, IdentityQueryEvents |
| Lateral Movement | LateralMovement | DeviceLogonEvents, SecurityEvent (4624 Type 3/10) |
| Collection | Collection | DeviceFileEvents, OfficeActivity |
| Command and Control | CommandAndControl | DeviceNetworkEvents, DnsEvents, CommonSecurityLog |
| Exfiltration | Exfiltration | DeviceNetworkEvents, DeviceFileEvents |
| Impact | Impact | SecurityEvent (1100, 1102), DeviceProcessEvents |
