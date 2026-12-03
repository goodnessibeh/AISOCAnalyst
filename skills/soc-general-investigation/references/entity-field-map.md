# Entity Field Map - same entity, different field names

Use this to write correlation queries across tools. "-" = not typically present. Confirm local field names (XSOAR custom fields, Splunk add-on fields) before relying on them.

## User / account
| Tool / table | Field(s) | Format |
|---|---|---|
| Entra SigninLogs / AuditLogs (Sentinel) | `UserPrincipalName`, `UserId` (object ID); AuditLogs `InitiatedBy.user.userPrincipalName`, `TargetResources[].userPrincipalName` | UPN |
| Defender EntraIdSignInEvents / CloudAppEvents | `AccountUpn`, `AccountObjectId`, `AccountDisplayName` | UPN / GUID |
| Defender Device* tables | `AccountName` (SAM), `AccountDomain`, `AccountSid`, `InitiatingProcessAccountUpn` | SAM / SID |
| Defender Email* / UrlClickEvents | `RecipientEmailAddress`, `SenderFromAddress`, `AccountUpn` | email/UPN |
| Defender Identity* | `AccountUpn`, `AccountName`, `AccountSid` | UPN / SAM |
| CrowdStrike | `UserName` (often `DOMAIN\user` or `user`), `UserSid`, `UserPrincipal` (some events) | SAM / SID |
| Splunk CIM | `user`, `src_user` (actor), Email: `src_user`/`recipient` | varies |
| Splunk Windows | `user`, `TargetUserName`, `SubjectUserName`, `src_user` | SAM |
| Splunk Azure add-on | `userPrincipalName` | UPN |
| XSOAR | `username`, `account`, `users`, `emailfrom`/`emailto` (custom - confirm) | varies |
Join tip: SID is the most reliable bridge between endpoint (SAM) and cloud (UPN) when `IdentityInfo` (Sentinel/Defender) gives `AccountSID` <-> `AccountUPN`.

## Host / device
| Tool | Field(s) |
|---|---|
| Defender | `DeviceName` (FQDN, lowercase), `DeviceId` |
| Entra sign-ins | `DeviceDetail.displayName`, `DeviceDetail.deviceId` (Sentinel); `DeviceName`, `EntraIdDeviceId` (Defender) |
| CrowdStrike | `ComputerName` (short name), `aid` (agent ID) |
| Splunk CIM | `dest` (target), `src` (source), `host` (forwarder host - not always the subject!) |
| Windows events | `Computer`, `ComputerName`, `Workstation_Name` |
| XSOAR | `hostname`, `devicename`, `deviceid` (custom - confirm) |
Join tip: normalise with `tolower(tostring(split(DeviceName, ".")[0]))` (KQL), `lower(mvindex(split(dest,"."),0))` (SPL), `lower(ComputerName)` (CQL).

## IP address
| Tool | Field(s) |
|---|---|
| Entra | `IPAddress` |
| Defender Device* | `RemoteIP`, `LocalIP`, `PublicIP` (DeviceInfo) |
| Defender Email | `SenderIPv4`, `SenderIPv6`; UrlClickEvents `IPAddress` |
| CloudAppEvents | `IPAddress` |
| CrowdStrike | `RemoteAddressIP4`, `LocalAddressIP4`, `aip` (external IP of the host) |
| Splunk CIM | `src`, `dest`, `src_ip`, `dest_ip` |
| XSOAR | `sourceip`, `destinationip` (custom - confirm) |

## File / hash
| Tool | Field(s) |
|---|---|
| Defender | `SHA256`, `SHA1`, `MD5`, `FileName`, `FolderPath`; initiating: `InitiatingProcessSHA256` / `InitiatingProcessSHA1` (SHA256 often empty, so use SHA1) |
| Defender Email | `EmailAttachmentInfo.SHA256`, `FileName` |
| CrowdStrike | `SHA256HashData`, `MD5HashData`, `ImageFileName` (full path), `FileName`, `TargetFileName` (written files) |
| Splunk CIM | `process_hash`, `file_hash`, `file_name`, `file_path`, `process_path` |
| XSOAR | `filesha256`, `filemd5`, `filename` (custom - confirm) |

## Process
| Tool | Process | Parent | Command line | ID |
|---|---|---|---|---|
| Defender | `FileName` | `InitiatingProcessFileName` (actor), `InitiatingProcessParentFileName` | `ProcessCommandLine` / `InitiatingProcessCommandLine` | `ProcessId` / `InitiatingProcessId` (+ creation time) |
| CrowdStrike | `ImageFileName` / `FileName` | `ParentBaseFileName` | `CommandLine` | `TargetProcessId`, `ParentProcessId`, `ContextProcessId` (+ `aid`) |
| Splunk CIM | `process_name` | `parent_process_name` | `process` | `process_id`, `parent_process_id`, `process_guid` |
| Windows 4688 / Sysmon 1 | `NewProcessName` / `Image` | `ParentProcessName` / `ParentImage` | `CommandLine` | `NewProcessId` / `ProcessGuid` |

## Network destination
| Tool | Domain / URL | Port |
|---|---|---|
| Defender | `RemoteUrl` (DeviceNetworkEvents), `Url`/`UrlDomain` (EmailUrlInfo), `Url` (UrlClickEvents) | `RemotePort` |
| CrowdStrike | `DomainName` (DnsRequest) | `RemotePort` |
| Splunk CIM | `url`, `url_domain` (Web), `query` (DNS), `dest` | `dest_port` |

## Email message
| Tool | Field(s) |
|---|---|
| Defender | `NetworkMessageId` (Microsoft 365 internal), `InternetMessageId` (RFC Message-ID header), `Subject` |
| Splunk CIM Email | `message_id`, `subject`, `src_user`, `recipient` |
| XSOAR phishing | `emailmessageid`, `emailsubject`, `emailfrom` (custom - confirm) |

## Time
| Tool | Field | Format |
|---|---|---|
| Sentinel | `TimeGenerated` | UTC datetime |
| Defender AH | `Timestamp` | UTC datetime |
| CrowdStrike | `@timestamp` (ms epoch), `ProcessStartTime`/`ContextTimeStamp` (s epoch) | epoch |
| Splunk | `_time` | epoch, displayed in user TZ |
| XSOAR | `created`, `occurred`, `modified` | ISO with offset; searches in UTC |
