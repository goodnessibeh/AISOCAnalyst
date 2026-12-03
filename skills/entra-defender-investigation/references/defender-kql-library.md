# Defender XDR Advanced Hunting Library

Replace `<...>`. Advanced hunting uses `Timestamp` and keeps 30 days. Use `DeviceName startswith "<host>"` because DeviceName is an FQDN.

## D1 - Duplicate / repeated alerts (same title + entity)
```kql
AlertInfo
| where Timestamp > ago(7d)
| join kind=inner (AlertEvidence | where Timestamp > ago(7d) | where EntityType in ("Machine","User","File","Ip","Url","MailMessage")
    | project AlertId, EntityType, DeviceName, AccountUpn, SHA256, RemoteIP, RemoteUrl, NetworkMessageId) on AlertId
| extend Entity = coalesce(DeviceName, AccountUpn, SHA256, RemoteIP, RemoteUrl, NetworkMessageId)
| summarize Alerts = dcount(AlertId), AlertIds = make_set(AlertId, 20), First = min(Timestamp), Last = max(Timestamp),
            Severities = make_set(Severity) by Title, EntityType, Entity
| where Alerts > 1
| order by Alerts desc
```
Filter to one entity by adding `| where Entity =~ "<value>"`.

## D2 - All evidence for an alert
```kql
AlertEvidence
| where AlertId == "<ALERT_ID>"
| project Timestamp, EntityType, EvidenceRole, EvidenceDirection, DeviceName, AccountUpn, AccountName, FileName, FolderPath,
          SHA1, SHA256, RemoteIP, RemoteUrl, ProcessCommandLine, NetworkMessageId, EmailSubject, AdditionalFields
```

## D3 - All alerts touching an entity (user or device)
```kql
let entity = "<host-or-upn>";
AlertEvidence
| where Timestamp > ago(30d)
| where DeviceName startswith entity or AccountUpn =~ entity or AccountName =~ entity
| distinct AlertId
| join kind=inner (AlertInfo) on AlertId
| project Timestamp, AlertId, Title, Severity, Category, ServiceSource, AttackTechniques
| order by Timestamp asc
```

## D4 - Process activity around alert time on a device
```kql
let host = "<DEVICE>";
let t0 = datetime(<ALERT_TIME_UTC>);
DeviceProcessEvents
| where Timestamp between ((t0 - 30m) .. (t0 + 60m))
| where DeviceName startswith host
| project Timestamp, AccountName, InitiatingProcessParentFileName, InitiatingProcessFileName, InitiatingProcessCommandLine,
          FileName, ProcessCommandLine, SHA256, ProcessIntegrityLevel
| order by Timestamp asc
```

## D5 - Hash prevalence across the estate
```kql
let h = "<SHA256_or_SHA1>";
union DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 == h or SHA1 == h
| summarize Devices = dcount(DeviceId), DeviceList = make_set(DeviceName, 50), Users = make_set(AccountName, 50),
            FileNames = make_set(FileName), Paths = make_set(FolderPath, 20), First = min(Timestamp), Last = max(Timestamp)
```

## D6 - Network connections made by a suspicious process
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where DeviceName startswith "<DEVICE>"
| where InitiatingProcessFileName =~ "<process.exe>" or InitiatingProcessSHA256 == "<SHA256>"
| where RemoteIPType == "Public"
| summarize Connections = count(), Ports = make_set(RemotePort), Urls = make_set(RemoteUrl), First = min(Timestamp), Last = max(Timestamp)
  by RemoteIP, ActionType
| order by Connections desc
```

## D7 - Files created by a process or from a download/attachment
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where DeviceName startswith "<DEVICE>"
| where ActionType in ("FileCreated","FileRenamed","FileModified")
| where InitiatingProcessFileName in~ ("<process.exe>","outlook.exe","msedge.exe","chrome.exe","winword.exe","excel.exe")
| project Timestamp, ActionType, FileName, FolderPath, SHA256, FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

## D8 - Persistence on a device (Run keys, services, scheduled tasks)
```kql
let host = "<DEVICE>";
union
 (DeviceRegistryEvents | where Timestamp > ago(7d) and DeviceName startswith host
   | where RegistryKey has_any (@"\CurrentVersion\Run", @"\CurrentVersion\RunOnce", @"\Winlogon", @"\Services\")
   | where ActionType in ("RegistryValueSet","RegistryKeyCreated")
   | project Timestamp, Type="Registry", Detail=strcat(RegistryKey," = ",RegistryValueData), By=InitiatingProcessFileName),
 (DeviceProcessEvents | where Timestamp > ago(7d) and DeviceName startswith host
   | where FileName in~ ("schtasks.exe","sc.exe") and ProcessCommandLine has_any ("/create","create","config")
   | project Timestamp, Type="Task/Service", Detail=ProcessCommandLine, By=InitiatingProcessFileName),
 (DeviceEvents | where Timestamp > ago(7d) and DeviceName startswith host
   | where ActionType in ("ScheduledTaskCreated","ServiceInstalled")
   | project Timestamp, Type=ActionType, Detail=tostring(AdditionalFields), By=InitiatingProcessFileName)
| order by Timestamp asc
```

## D9 - Email details by NetworkMessageId
```kql
EmailEvents
| where Timestamp > ago(30d)
| where NetworkMessageId == "<NETWORK_MESSAGE_ID>"
| project Timestamp, SenderFromAddress, SenderMailFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject,
          AuthenticationDetails, ThreatTypes, DetectionMethods, DeliveryAction, DeliveryLocation, LatestDeliveryLocation, UrlCount, AttachmentCount
```
URLs and attachments in it:
```kql
let mid = "<NETWORK_MESSAGE_ID>";
union (EmailUrlInfo | where NetworkMessageId == mid | project NetworkMessageId, Kind="URL", Value=Url, Extra=UrlDomain),
      (EmailAttachmentInfo | where NetworkMessageId == mid | project NetworkMessageId, Kind="Attachment", Value=FileName, Extra=SHA256)
```

## D10 - Campaign blast radius (same sender / subject / URL / attachment)
```kql
let sender = "<sender@domain>";
let subj = "<subject>";
let dom = "<url-domain>";
let hash = "<attachment-sha256>";
let byUrl = EmailUrlInfo | where Timestamp > ago(14d) and UrlDomain =~ dom | distinct NetworkMessageId;
let byAtt = EmailAttachmentInfo | where Timestamp > ago(14d) and SHA256 == hash | distinct NetworkMessageId;
EmailEvents
| where Timestamp > ago(14d)
| where SenderFromAddress =~ sender or Subject == subj or NetworkMessageId in (byUrl) or NetworkMessageId in (byAtt)
| join kind=leftouter (EmailPostDeliveryEvents | where Timestamp > ago(14d) | summarize PostActions = make_set(strcat(ActionType,":",ActionResult)) by NetworkMessageId) on NetworkMessageId
| project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction, LatestDeliveryLocation, PostActions
| order by Timestamp asc
```
Delete unused `let` lines/conditions if you only have some of the values.

## D11 - Who clicked
```kql
UrlClickEvents
| where Timestamp > ago(14d)
| where Url has "<domain-or-url>" or NetworkMessageId == "<NETWORK_MESSAGE_ID>"
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, ThreatTypes, Workload, IPAddress, NetworkMessageId
| order by Timestamp asc
```
Suspicious if: `ActionType == "ClickAllowed"` or `IsClickedThrough == true`. Follow with Entra sign-ins for each AccountUpn within 2 hours.

## D12 - Inbox / forwarding / transport rules
```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox","New-TransportRule","Set-TransportRule")
| where AccountDisplayName has "<user>" or AccountObjectId == "<object-id>"
| project Timestamp, ActionType, AccountDisplayName, AccountObjectId, IPAddress, CountryCode, ISP, UserAgent,
          RuleConfig = tostring(RawEventData.Parameters), UncommonForUser
```
Suspicious if: `ForwardTo`, `ForwardAsAttachmentTo`, `RedirectTo`, `ForwardingSmtpAddress`, or `DeleteMessage`/`MoveToFolder` with finance/security keywords, from an uncommon ISP/country.

## D13 - Lateral movement: account logging on to many devices
```kql
DeviceLogonEvents
| where Timestamp > ago(24h)
| where LogonType in ("RemoteInteractive","Network") and ActionType == "LogonSuccess"
| where isnotempty(RemoteIP) and AccountName !endswith "$"
| summarize Targets = dcount(DeviceName), TargetList = make_set(DeviceName, 50), Sources = make_set(RemoteIP, 20)
  by AccountDomain, AccountName
| where Targets > 3
| order by Targets desc
```

## D14 - Ransomware precursors
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete","shadows"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has_all ("shadowcopy","delete"))
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled","bootstatuspolicy"))
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_all ("delete","catalog"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```
Any row: **ESCALATE IMMEDIATELY**.

## D15 - Device context
```kql
DeviceInfo
| where Timestamp > ago(7d)
| where DeviceName startswith "<DEVICE>"
| summarize arg_max(Timestamp, *) by DeviceId
| project Timestamp, DeviceName, OSPlatform, OSVersion, DeviceType, IsInternetFacing, ExposureLevel, OnboardingStatus, LoggedOnUsers, PublicIP, MachineGroup
```
