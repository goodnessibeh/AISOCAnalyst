# Entra ID KQL Library

Replace `<...>`. Sentinel queries use `TimeGenerated` and string `ResultType`. Defender queries use `Timestamp` and int `ErrorCode`.

## E1 - User sign-in history with context (Sentinel)
```kql
let upn = "<user@domain>";
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d)
| where UserPrincipalName =~ upn
| extend Country = tostring(LocationDetails.countryOrRegion), City = tostring(LocationDetails.city),
         OS = tostring(DeviceDetail.operatingSystem), Browser = tostring(DeviceDetail.browser),
         Compliant = tostring(DeviceDetail.isCompliant), Managed = tostring(DeviceDetail.isManaged)
| project TimeGenerated, Type, IPAddress, AutonomousSystemNumber, Country, City, AppDisplayName, ClientAppUsed,
          ResultType, ResultDescription, AuthenticationRequirement, ConditionalAccessStatus,
          RiskLevelDuringSignIn, OS, Browser, Compliant, Managed, SessionId, UserAgent
| order by TimeGenerated asc
```
Note: `AADNonInteractiveUserSignInLogs` stores `LocationDetails`/`DeviceDetail` as strings. If those columns come back empty, add `| extend LocationDetails = todynamic(LocationDetails), DeviceDetail = todynamic(DeviceDetail)` right after `union`.

Same in Defender:
```kql
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where AccountUpn =~ "<user@domain>"
| project Timestamp, IPAddress, Country, City, Application, ResourceDisplayName, ClientAppUsed, LogonType,
          ErrorCode, AuthenticationRequirement, ConditionalAccessStatus, RiskLevelDuringSignIn, RiskState,
          IsManaged, IsCompliant, DeviceName, SessionId, UserAgent
| order by Timestamp asc
```

## E2 - Baseline vs. new: countries/IPs never seen for this user
```kql
let upn = "<user@domain>";
let known = SigninLogs
| where TimeGenerated between (ago(30d) .. ago(1d)) and UserPrincipalName =~ upn and ResultType == "0"
| summarize by IPAddress, Country = tostring(LocationDetails.countryOrRegion);
SigninLogs
| where TimeGenerated > ago(1d) and UserPrincipalName =~ upn
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=leftanti known on IPAddress
| project TimeGenerated, IPAddress, Country, AppDisplayName, ResultType, AuthenticationRequirement, UserAgent
```

## E3 - MFA fatigue: denials followed by success
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName =~ "<user@domain>"
| summarize MfaDenied = countif(ResultType == "500121"),
            Success = countif(ResultType == "0"),
            FirstDenied = minif(TimeGenerated, ResultType == "500121"),
            FirstSuccessAfter = minif(TimeGenerated, ResultType == "0"),
            IPs = make_set(IPAddress), Apps = make_set(AppDisplayName)
  by UserPrincipalName, bin(TimeGenerated, 1h)
| where MfaDenied >= 3
```
Suspicious if: MfaDenied >= 3 and Success > 0 in the same hour, from an IP not in the baseline.

## E4 - Password spray (one IP, many users)
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType in ("50126","50053","50034","50057")
| summarize Users = dcount(UserPrincipalName), Attempts = count(), UserList = make_set(UserPrincipalName, 50),
            Codes = make_set(ResultType), Apps = make_set(AppDisplayName), ClientApps = make_set(ClientAppUsed)
  by IPAddress, bin(TimeGenerated, 1h)
| where Users >= 10
| order by Users desc
```
Then check for successes from those IPs:
```kql
let sprayIPs = dynamic(["<IP1>","<IP2>"]);
SigninLogs
| where TimeGenerated > ago(7d)
| where IPAddress in (sprayIPs) and ResultType in ("0","50074","50076","500121","53003")
| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, ResultDescription, AppDisplayName
```
Any row = password was correct for that user: escalate.

## E5 - Brute force on one user
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName =~ "<user@domain>"
| summarize Failures = countif(ResultType != "0"), Successes = countif(ResultType == "0"),
            Codes = make_set(ResultType), FirstFail = minif(TimeGenerated, ResultType != "0"),
            LastSuccess = maxif(TimeGenerated, ResultType == "0")
  by IPAddress, Country = tostring(LocationDetails.countryOrRegion)
| order by Failures desc
```

## E6 - What did the user change after signing in? (AuditLogs)
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where tostring(InitiatedBy.user.userPrincipalName) =~ "<user@domain>"
| extend ActorIP = tostring(InitiatedBy.user.ipAddress)
| mv-expand Target = TargetResources
| project TimeGenerated, OperationName, Result, ActorIP,
          TargetName = coalesce(tostring(Target.userPrincipalName), tostring(Target.displayName)), Category
| order by TimeGenerated asc
```

## E7 - MFA method changes
```kql
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName has_any ("registered security info", "changed default security info", "deleted security info", "Update user")
| where Category == "UserManagement"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress)
| mv-expand Target = TargetResources
| extend TargetUser = tostring(Target.userPrincipalName)
| where TargetUser =~ "<user@domain>" or Actor =~ "<user@domain>"
| project TimeGenerated, OperationName, Result, Actor, ActorIP, TargetUser, ResultReason
```

## E8 - OAuth consent and app permission grants
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Consent to application", "Add OAuth2PermissionGrant", "Add app role assignment to service principal", "Add service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand Target = TargetResources
| extend AppName = tostring(Target.displayName), AppId = tostring(Target.id)
| mv-expand Prop = Target.modifiedProperties
| where tostring(Prop.displayName) in ("ConsentAction.Permissions", "DelegatedPermissionGrant.Scope", "AppRole.Value")
| project TimeGenerated, OperationName, Actor, AppName, AppId, Permissions = tostring(Prop.newValue), Result
```
Suspicious if: Mail.*, Files.ReadWrite.All, Directory.*, offline_access granted to a new or unverified app.

## E9 - Risk detections for a user
```kql
AADUserRiskEvents
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ "<user@domain>"
| project TimeGenerated, RiskEventType, RiskLevel, RiskState, RiskDetail, DetectionTimingType, IpAddress,
          Location = tostring(Location.countryOrRegion), Source, Activity
| order by TimeGenerated desc
```
Current risk state:
```kql
AADRiskyUsers
| where TimeGenerated > ago(7d)
| where UserPrincipalName =~ "<user@domain>"
| summarize arg_max(TimeGenerated, *) by UserPrincipalName
| project TimeGenerated, UserPrincipalName, RiskLevel, RiskState, RiskDetail, RiskLastUpdatedDateTime
```

## E10 - Privileged role assignments
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "Add member to role" or OperationName has "Add eligible member to role"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand Target = TargetResources
| extend TargetUser = tostring(Target.userPrincipalName)
| mv-expand Prop = Target.modifiedProperties
| where tostring(Prop.displayName) == "Role.DisplayName"
| project TimeGenerated, OperationName, Actor, TargetUser, Role = tostring(Prop.newValue), Result
```

## E11 - App credential added (persistence)
```kql
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName has_any ("Certificates and secrets management", "Add service principal credentials")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand Target = TargetResources
| project TimeGenerated, OperationName, Actor, App = tostring(Target.displayName), AppId = tostring(Target.id), Result
```

## E12 - Same session from multiple IPs/countries (token theft indicator)
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where isnotempty(SessionId)
| summarize IPs = dcount(IPAddress), Countries = dcount(tostring(LocationDetails.countryOrRegion)),
            IPList = make_set(IPAddress), Users = make_set(UserPrincipalName)
  by SessionId
| where Countries > 1
```

## E13 - Legacy authentication use
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ClientAppUsed in ("Exchange ActiveSync", "IMAP4", "POP3", "Authenticated SMTP", "Other clients", "Exchange Web Services", "MAPI Over HTTP", "Offline Address Book", "Exchange Online PowerShell", "AutoDiscover")
| summarize Attempts = count(), Success = countif(ResultType == "0"), IPs = make_set(IPAddress) by UserPrincipalName, ClientAppUsed
```

## E14 - Activity by an IP across all users
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d)
| where IPAddress == "<IP>"
| summarize Attempts = count(), Success = countif(ResultType == "0"), Users = make_set(UserPrincipalName),
            Apps = make_set(AppDisplayName), Codes = make_set(ResultType), First = min(TimeGenerated), Last = max(TimeGenerated)
```
