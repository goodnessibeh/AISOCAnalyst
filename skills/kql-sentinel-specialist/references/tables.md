# Log Tables Reference

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Log Tables Quick Reference

> Full schemas with all columns: see `references/tables.md`

### Windows Security

| Table | Purpose | Key Columns |
|---|---|---|
| `SecurityEvent` | Windows Security Event Log | EventID, Account, Computer, Activity, LogonType |
| `WindowsEvent` | New Windows event format | EventID, EventData (dynamic), Computer |
| `Event` | Windows System/Application log | EventLog, EventID, Source, RenderedDescription |
| `WindowsFirewall` | Windows Firewall logs | Action, Protocol, SourceIP, DestinationIP |

### Identity & Access (Entra ID)

| Table | Purpose | Key Columns |
|---|---|---|
| `SigninLogs` | Interactive sign-ins | UserPrincipalName, ResultType, IPAddress, Location, AppDisplayName |
| `AADNonInteractiveUserSignInLogs` | Non-interactive sign-ins | Same schema as SigninLogs |
| `AADServicePrincipalSignInLogs` | Service principal sign-ins | ServicePrincipalName, IPAddress |
| `AADManagedIdentitySignInLogs` | Managed identity sign-ins | ServicePrincipalName |
| `AuditLogs` | Entra ID directory changes | OperationName, Category, Result, TargetResources, InitiatedBy |
| `IdentityInfo` (UEBA) | User enrichment | AccountUPN, Department, JobTitle, Manager, RiskLevel |

### Microsoft 365

| Table | Purpose | Key Columns |
|---|---|---|
| `OfficeActivity` | M365 audit events | Operation, UserId, ClientIP, OfficeWorkload |
| `EmailEvents` | Email metadata (Defender) | SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction |
| `EmailAttachmentInfo` | Attachment details | FileName, FileType, SHA256, ThreatTypes, DetectionMethods |
| `EmailUrlInfo` | URLs in emails | Url, UrlDomain, UrlLocation |
| `EmailPostDeliveryEvents` | Post-delivery actions | Action (ZAP, Manual removal), ActionType |

### Defender for Endpoint

| Table | Purpose | Key Columns |
|---|---|---|
| `DeviceProcessEvents` | Process creation | FileName, ProcessCommandLine, InitiatingProcessFileName, AccountName |
| `DeviceNetworkEvents` | Network connections | RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName |
| `DeviceFileEvents` | File operations | FileName, FolderPath, SHA256, ActionType |
| `DeviceRegistryEvents` | Registry changes | RegistryKey, RegistryValueName, RegistryValueData, ActionType |
| `DeviceLogonEvents` | Device logons | AccountName, LogonType, RemoteIP |
| `DeviceImageLoadEvents` | DLL loads | FileName, FolderPath, SHA256, InitiatingProcessFileName |
| `DeviceEvents` | Misc device events | ActionType, AdditionalFields |
| `DeviceInfo` | Device inventory | DeviceName, OSPlatform, OSVersion, PublicIP |
| `DeviceNetworkInfo` | Network config | NetworkAdapterType, IPAddresses, MacAddress |
| `DeviceTvmSoftwareInventory` | Software inventory | SoftwareName, SoftwareVersion, CveId |
| `DeviceTvmSoftwareVulnerabilities` | Vulnerabilities | CveId, VulnerabilitySeverityLevel |

### Defender for Identity

| Table | Purpose | Key Columns |
|---|---|---|
| `IdentityLogonEvents` | AD logon events | AccountUpn, LogonType, Protocol, DestinationDeviceName |
| `IdentityQueryEvents` | AD queries (LDAP, DNS) | QueryType, QueryTarget, AccountUpn |
| `IdentityDirectoryEvents` | AD directory changes | ActionType, TargetAccountUpn, Application |

### Syslog & Linux

| Table | Purpose | Key Columns |
|---|---|---|
| `Syslog` | Linux syslog | Facility, SeverityLevel, SyslogMessage, HostName, ProcessName |
| `CommonSecurityLog` | CEF-formatted logs | DeviceVendor, DeviceProduct, Activity, SourceIP, DestinationIP |

### Azure Platform

| Table | Purpose | Key Columns |
|---|---|---|
| `AzureActivity` | Azure control plane | OperationNameValue, CategoryValue, Caller, ResourceGroup |
| `AzureDiagnostics` | Azure resource logs | ResourceType, Category, OperationName, ResultType |
| `AzureMetrics` | Azure metrics | MetricName, Average, Total, ResourceId |

### Threat Intelligence

| Table | Purpose | Key Columns |
|---|---|---|
| `ThreatIntelligenceIndicator` | IOCs | ThreatType, DomainName, NetworkIP, Url, FileHashValue, ExpirationDateTime |

### UEBA & Behavior

| Table | Purpose | Key Columns |
|---|---|---|
| `BehaviorAnalytics` | UEBA anomalies | UserPrincipalName, ActivityType, InvestigationPriority, UsersInsights |
| `IdentityInfo` | Identity enrichment | AccountUPN, Department, JobTitle, Manager, City, Country |

### Sentinel Internal

| Table | Purpose | Key Columns |
|---|---|---|
| `SecurityAlert` | All provider alerts | AlertName, AlertSeverity, Entities, Tactics, ProviderName |
| `SecurityIncident` | Sentinel incidents | Title, Severity, Status, Owner, Labels |
| `Watchlist` | Watchlist items | WatchlistAlias, SearchKey, LastUpdatedTimeUTC |
| `_GetWatchlist('alias')` | Query watchlist | Returns watchlist as table |

### ASIM Normalized Tables

| Parser Function | Source Tables | Schema |
|---|---|---|
| `_Im_Authentication()` | SigninLogs, SecurityEvent, Syslog | TargetUsername, SrcIpAddr, EventResult |
| `_Im_NetworkSession()` | CommonSecurityLog, AzureNSG, WindowsFirewall | SrcIpAddr, DstIpAddr, DstPortNumber |
| `_Im_Dns()` | DnsEvents, Syslog, CommonSecurityLog | DnsQuery, DnsResponseName, SrcIpAddr |
| `_Im_ProcessCreate()` | SecurityEvent, DeviceProcessEvents | TargetProcessName, TargetProcessCommandLine, ActorUsername |
| `_Im_FileEvent()` | DeviceFileEvents, SecurityEvent | TargetFileName, TargetFilePath, ActorUsername |
| `_Im_WebSession()` | CommonSecurityLog, AzureDiagnostics | Url, DstIpAddr, HttpStatusCode |
| `_Im_RegistryEvent()` | DeviceRegistryEvents, SecurityEvent | RegistryKey, RegistryValue, ActorUsername |
| `_Im_AuditEvent()` | AuditLogs, AzureActivity | Operation, ActorUsername, Object |

