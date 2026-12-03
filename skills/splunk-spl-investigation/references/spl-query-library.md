# SPL Query Library (SOC L1)

Replace `<...>` placeholders. Default window `earliest=-24h`. Confirm index/sourcetype names locally.

## Authentication (A)

### A1 - Brute force against a user (Windows)
```spl
index=<IDX_WIN> sourcetype IN ("XmlWinEventLog:Security","WinEventLog:Security") EventCode=4625 earliest=-24h user="<USER>"
| stats count, values(src_ip) as src_ips, values(Sub_Status) as sub_status, earliest(_time) as first, latest(_time) as last by user, dest
| eval first=strftime(first,"%F %T"), last=strftime(last,"%F %T")
```
Suspicious if: high count from few IPs; followed by a 4624 success (run A3).

### A2 - Password spray (one source, many users) - CIM
```spl
| tstats summariesonly=true count, dc(Authentication.user) as users, values(Authentication.app) as apps from datamodel=Authentication where Authentication.action=failure earliest=-24h by Authentication.src
| `drop_dm_object_name(Authentication)`
| where users >= 10
| sort - users
```
Suspicious if: one src with many distinct users and low count per user.

### A3 - Failures followed by success from the same source
```spl
| tstats summariesonly=true count from datamodel=Authentication where earliest=-24h (Authentication.user="<USER>" OR Authentication.src="<IP>") by _time span=5m, Authentication.action, Authentication.src, Authentication.user, Authentication.app
| `drop_dm_object_name(Authentication)`
| stats sum(eval(if(action="failure",count,0))) as failures, sum(eval(if(action="success",count,0))) as successes, min(_time) as first, max(_time) as last by src, user, app
| where failures > 5 AND successes > 0
```

### A4 - Entra ID sign-ins for a user (Splunk Add-on for Azure)
```spl
index=<IDX_AZURE> sourcetype="azure:aad:signin" earliest=-7d userPrincipalName="<UPN>"
| eval errorCode='status.errorCode', country='location.countryOrRegion', city='location.city'
| table _time, userPrincipalName, ipAddress, country, city, appDisplayName, clientAppUsed, errorCode, status.failureReason, conditionalAccessStatus, riskLevelDuringSignIn, deviceDetail.operatingSystem, deviceDetail.browser
| sort _time
```
Field names follow the Graph signIn schema (camelCase). If data comes via Event Hub (`mscs:azure:eventhub`), fields are nested under `properties.*`. Adjust.

### A5 - Impossible travel candidates (distinct countries per user)
```spl
index=<IDX_AZURE> sourcetype="azure:aad:signin" earliest=-24h status.errorCode=0
| eval country='location.countryOrRegion'
| stats dc(country) as countries, values(country) as country_list, values(ipAddress) as ips, earliest(_time) as first, latest(_time) as last by userPrincipalName
| where countries > 1
```
Suspicious if: countries far apart within hours; IPs not VPN/corporate egress.

### A6 - Account/group changes (Windows AD)
```spl
index=<IDX_WIN> EventCode IN (4720,4722,4724,4728,4732,4738,4756,4740,4767) earliest=-24h
| eval action=case(EventCode=4720,"user created",EventCode=4722,"user enabled",EventCode=4724,"password reset",EventCode IN (4728,4732,4756),"added to group",EventCode=4738,"user changed",EventCode=4740,"locked out",EventCode=4767,"unlocked")
| table _time, EventCode, action, src_user, user, Group_Name, dest
```

### A7 - Privileged group additions
```spl
index=<IDX_WIN> EventCode IN (4728,4732,4756) earliest=-7d Group_Name IN ("Domain Admins","Enterprise Admins","Administrators","Schema Admins","Account Operators","Backup Operators")
| table _time, src_user, user, Group_Name, dest
```

### A8 - Lateral movement: one account logging on to many hosts
```spl
index=<IDX_WIN> EventCode=4624 Logon_Type IN (3,10) earliest=-24h user!="*$"
| stats dc(dest) as hosts, values(dest) as host_list, values(src_ip) as src by user
| where hosts > 5
| sort - hosts
```

## Endpoint (E)

### E1 - Process executions on a host (CIM)
```spl
| tstats summariesonly=true count, min(_time) as first, max(_time) as last from datamodel=Endpoint.Processes where Processes.dest="<HOST>" earliest=-24h by Processes.user, Processes.parent_process_name, Processes.process_name, Processes.process, Processes.process_hash
| `drop_dm_object_name(Processes)`
| eval first=strftime(first,"%F %T"), last=strftime(last,"%F %T")
| sort first
```

### E2 - Encoded / obfuscated PowerShell
```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes where Processes.process_name IN ("powershell.exe","pwsh.exe") (Processes.process="*-enc*" OR Processes.process="*-EncodedCommand*" OR Processes.process="*FromBase64String*" OR Processes.process="*IEX*" OR Processes.process="*DownloadString*" OR Processes.process="*-w hidden*") earliest=-24h by Processes.dest, Processes.user, Processes.parent_process_name, Processes.process
| `drop_dm_object_name(Processes)`
```

### E3 - Office / browser spawning shells (initial access)
```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes where Processes.parent_process_name IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","msedge.exe","chrome.exe","acrord32.exe") Processes.process_name IN ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","certutil.exe","bitsadmin.exe") earliest=-24h by Processes.dest, Processes.user, Processes.parent_process_name, Processes.process
| `drop_dm_object_name(Processes)`
```

### E4 - Hash prevalence (how many hosts ran this file)
```spl
| tstats summariesonly=true dc(Processes.dest) as hosts, values(Processes.dest) as host_list, min(_time) as first from datamodel=Endpoint.Processes where Processes.process_hash="*<SHA256>*" earliest=-30d by Processes.process_name
| `drop_dm_object_name(Processes)`
```
Suspicious if: rare (1-2 hosts) and unsigned/unknown; widespread can mean either legit software or an outbreak.

### E5 - Remote execution tools (PsExec, WMI, WinRM)
```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes where (Processes.process_name IN ("psexec.exe","psexesvc.exe","wmic.exe","winrs.exe") OR Processes.parent_process_name IN ("wmiprvse.exe","wsmprovhost.exe","psexesvc.exe")) earliest=-24h by Processes.dest, Processes.user, Processes.parent_process_name, Processes.process
| `drop_dm_object_name(Processes)`
```

## Network (N)

### N1 - Connections to a suspicious IP/domain
```spl
| tstats summariesonly=true count, sum(All_Traffic.bytes_out) as bytes_out, values(All_Traffic.dest_port) as ports, min(_time) as first, max(_time) as last from datamodel=Network_Traffic where All_Traffic.dest="<IP>" earliest=-7d by All_Traffic.src, All_Traffic.action
| `drop_dm_object_name(All_Traffic)`
```

### N2 - Proxy hits for a domain
```spl
| tstats summariesonly=true count, values(Web.url) as urls, values(Web.user) as users from datamodel=Web where Web.url_domain="*<DOMAIN>*" earliest=-7d by Web.src, Web.action, Web.status
| `drop_dm_object_name(Web)`
```

### N3 - Beaconing (regular interval) from a host
```spl
index=<IDX_FW> src="<SRC_IP>" earliest=-24h
| sort 0 _time
| streamstats current=f last(_time) as prev by src, dest, dest_port
| eval delta=_time-prev
| stats count, avg(delta) as avg_interval, stdev(delta) as stdev_interval by src, dest, dest_port
| where count > 20 AND stdev_interval < (avg_interval*0.1)
```

### N4 - Large outbound transfers
```spl
| tstats summariesonly=true sum(All_Traffic.bytes_out) as bytes_out from datamodel=Network_Traffic where All_Traffic.src="<SRC>" earliest=-24h by All_Traffic.dest, All_Traffic.dest_port
| `drop_dm_object_name(All_Traffic)`
| eval MB_out=round(bytes_out/1024/1024,2)
| where MB_out > 100
| sort - MB_out
```

## Email (M)

### M1 - All recipients of a message (by sender/subject)
```spl
| tstats summariesonly=true count, values(All_Email.recipient) as recipients, values(All_Email.action) as actions from datamodel=Email where All_Email.src_user="<SENDER>" earliest=-7d by All_Email.subject
| `drop_dm_object_name(All_Email)`
```

### M2 - Who clicked the phishing URL (proxy)
```spl
| tstats summariesonly=true count, min(_time) as first_click from datamodel=Web where Web.url="*<URL_OR_DOMAIN>*" earliest=-7d by Web.user, Web.src, Web.action, Web.status
| `drop_dm_object_name(Web)`
```
Suspicious if: `action=allowed`, HTTP 200, then a sign-in from a new IP for the same user (run A4).

### M3 - M365 inbox rules created (unified audit log)
```spl
index=<IDX_M365> sourcetype="o365:management:activity" Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules") earliest=-7d
| table _time, UserId, ClientIP, Operation, Parameters{}.Name, Parameters{}.Value
```

## Web (W)

### W1 - Uploads to file-sharing / paste sites
```spl
| tstats summariesonly=true sum(Web.bytes_out) as bytes_out, count from datamodel=Web where Web.http_method IN ("POST","PUT") Web.url_domain IN ("*mega.nz","*dropbox.com","*wetransfer.com","*pastebin.com","*file.io","*anonfiles*","*transfer.sh") earliest=-24h by Web.user, Web.src, Web.url_domain
| `drop_dm_object_name(Web)`
| eval MB_out=round(bytes_out/1024/1024,2)
```

## CrowdStrike in Splunk (C)

### C1 - Falcon detections (Event Streams add-on)
```spl
index=<IDX_EDR> sourcetype="CrowdStrike:Event:Streams:JSON" metadata.eventType="DetectionSummaryEvent" earliest=-7d
| table _time, event.ComputerName, event.UserName, event.DetectName, event.Severity, event.Tactic, event.Technique, event.FileName, event.CommandLine, event.SHA256String, event.FalconHostLink
```
(Newer Falcon tenants may emit `EppDetectionSummaryEvent`. Run a `| stats count by metadata.eventType` to confirm.)

### C2 - Falcon sensor process telemetry (FDR)
```spl
index=<IDX_EDR> sourcetype="crowdstrike:events:sensor" event_simpleName=ProcessRollup2 ComputerName="<HOST>" earliest=-24h
| table _time, ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData, ParentBaseFileName
```
