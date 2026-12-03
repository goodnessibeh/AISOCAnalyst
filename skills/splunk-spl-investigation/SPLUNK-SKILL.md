---
name: splunk-spl-investigation
description: Write and explain Splunk SPL searches for SOC L1 triage - raw-index searches, CIM data model tstats searches, Splunk Enterprise Security findings (notables) and risk, deduplication of findings, and correlation of Windows, Entra ID/Azure, Defender, CrowdStrike, firewall, proxy and email data in Splunk. Use whenever the analyst needs a Splunk query or is interpreting Splunk output.
---

# Splunk SPL Investigation

Sources: Splunk CIM 6.x data model reference (Authentication, Endpoint, Network_Traffic, Web, Email, Change), Splunk Enterprise Security 8.x docs (findings model).

## 1. Environment facts to confirm first
Index and sourcetype names are site-specific. Always write them as placeholders and list them for the analyst to confirm:
`<IDX_WIN>` Windows event logs, `<IDX_AZURE>` Entra/Azure, `<IDX_M365>` M365/Defender, `<IDX_EDR>` CrowdStrike, `<IDX_FW>` firewall, `<IDX_PROXY>` proxy, `<IDX_EMAIL>` mail gateway.

Common sourcetypes (verify locally; they depend on the installed add-on):
| Data | Typical sourcetype(s) |
|---|---|
| Windows Security | `XmlWinEventLog:Security`, `WinEventLog:Security` |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Entra ID sign-in / audit | `azure:aad:signin`, `azure:aad:audit`, or `mscs:azure:eventhub` (Event Hub) |
| M365 / Defender alerts | `o365:management:activity`, `ms:defender:*`/Graph security add-on types |
| CrowdStrike | `CrowdStrike:Event:Streams:JSON` (Event Streams), `crowdstrike:events:sensor` (FDR) |
| Palo Alto firewall | `pan:traffic`, `pan:threat` |

Discovery search (use when the analyst doesn't know where data lives):
```spl
| tstats count where index=* earliest=-24h by index, sourcetype | sort - count
```

## 2. Writing rules
1. **Always** start with `index=` and `sourcetype=`, and set a time range: `earliest=-24h latest=now` or absolute `earliest="12/01/2026:00:00:00"`.
2. Filter as early as possible (in the base search), then `| where`, `| stats`, `| table`.
3. Prefer `stats` over `transaction` and `join` (faster, no limits). Use `values()`, `dc()`, `earliest()`, `latest()`.
4. For accelerated CIM data use `| tstats summariesonly=true ... from datamodel=<Model>.<Dataset>`. If results are empty, retry with `summariesonly=false` (unaccelerated or out-of-range data).
5. Strip data model prefixes with `` `drop_dm_object_name(Authentication)` `` (CIM/ES macro). If the macro is missing, use `| rename Authentication.* as *`.
6. Convert times for readability: `| eval first_seen=strftime(first, "%Y-%m-%d %H:%M:%S %Z")`. Splunk displays time in the user's profile time zone. State that, and convert to UTC for reports.
7. Escape backslashes in Windows paths inside quotes: `"C:\\Windows\\System32\\*"`.
8. Case: field values are case-insensitive in base search, case-sensitive in `where` (use `lower()`).

## 3. CIM quick reference (fields that exist across vendors)
| Data model | Key fields |
|---|---|
| Authentication | `action` (success/failure), `app`, `user`, `src`, `dest`, `signature`, `signature_id`, `reason_id`, `authentication_service`, `user_agent` |
| Endpoint.Processes | `dest`, `user`, `process_name`, `process`, `process_path`, `process_hash`, `parent_process_name`, `parent_process`, `process_id`, `parent_process_id`, `process_guid` |
| Endpoint.Filesystem | `dest`, `file_name`, `file_path`, `file_hash`, `action`, `user` |
| Endpoint.Registry | `dest`, `registry_path`, `registry_key_name`, `registry_value_data`, `action` |
| Network_Traffic | `src`, `src_port`, `dest`, `dest_port`, `transport`, `action`, `bytes_out`, `bytes_in`, `app` |
| Web | `src`, `user`, `url`, `url_domain`, `http_method`, `status`, `http_user_agent`, `bytes_out`, `action` |
| Email | `src_user` (sender), `recipient`, `subject`, `file_name`, `file_hash`, `url`, `action`, `message_id` |
| Change | `object`, `object_category`, `action`, `user` (actor), `command`, `result` |

## 4. Splunk Enterprise Security (ES 8.x) - findings
In ES 8.0+ **notable events are called "findings"**, risk events are **"intermediate findings"**, and grouped findings are **"finding groups"** in **investigations** (Mission Control). The `notable` macro and `index=notable` still return findings.

All findings for an entity, last 7 days:
```spl
`notable` earliest=-7d
| search src="<IP>" OR dest="<HOST>" OR user="<USER>"
| table _time, rule_name, urgency, status_label, owner, src, dest, user, event_id
| sort - _time
```
Risk (intermediate findings) on an entity:
```spl
index=risk earliest=-7d (risk_object="<USER_OR_HOST>")
| stats sum(risk_score) as total_risk, values(source) as detections, values(threat_object) as threat_objects, dc(source) as detection_count by risk_object, risk_object_type
```

## 5. Deduplication in Splunk
Duplicate findings (same rule + same entity):
```spl
`notable` earliest=-7d
| stats count, earliest(_time) as first, latest(_time) as last, values(event_id) as event_ids, values(status_label) as statuses by rule_name, src, dest, user
| where count > 1
| eval first=strftime(first,"%F %T"), last=strftime(last,"%F %T")
| sort - count
```
Duplicate raw alerts from any source (normalise first):
```spl
index=<IDX> sourcetype=<ST> earliest=-24h
| eval key=lower(coalesce(signature, alert_name, rule_name))."|".lower(coalesce(dest, host, ComputerName))."|".lower(coalesce(user, UserName))
| stats count, earliest(_time) as first, latest(_time) as last by key
| where count > 1
```
Decision rules are the same as the XSOAR skill (duplicate vs recurrence vs related).

## 6. Correlation by incident type
Full query library: `references/spl-query-library.md`. Pick by incident type:
| Incident type | Queries in library |
|---|---|
| Brute force / password spray | A1, A2, A3 |
| Impossible travel / risky sign-in (Entra in Splunk) | A4, A5 |
| Account changes / privilege escalation | A6, A7 |
| Malware / suspicious process | E1, E2, E3, E4 |
| Lateral movement | A8, E5 |
| C2 / beaconing / suspicious network | N1, N2, N3 |
| Phishing | M1, M2, M3 |
| Data exfiltration | N4, W1 |
| CrowdStrike data in Splunk | C1, C2 |

## 7. Output format for every query
```
Purpose: <one line>
<spl code block>
Suspicious if: <what to look for>
Adjust: <placeholders to confirm>
```

## 8. Interpreting results - quick tips
- Windows 4625 `Status/Sub_Status`: `0xC000006A` bad password, `0xC0000064` user doesn't exist, `0xC0000234` locked out, `0xC0000072` disabled, `0xC000006F` outside logon hours, `0xC0000071` expired password.
- Windows logon types: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network cleartext, 9 new credentials (runas /netonly), 10 RemoteInteractive (RDP), 11 cached.
- Many failures then one success from the same src = likely compromise: escalate.
- One src failing against many users (high `dc(user)`) = password spray.
- Regular intervals between connections (low stdev of interval) = beaconing.
