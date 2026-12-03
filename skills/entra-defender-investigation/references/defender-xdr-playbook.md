
# Microsoft Defender XDR Investigation

Sources: Microsoft Learn - advanced hunting schema (AlertInfo, AlertEvidence, Device*, Email*, UrlClickEvents, Identity*, CloudAppEvents), "Hunt for threats across devices, emails, apps, and identities", and Defender alert-grading playbooks (inbox forwarding/manipulation rules, email forwarding). For KQL language help use `kql-sentinel-specialist`; for sign-in analysis see `references/entra-id-playbook.md`. Query library: `references/defender-kql-library.md`.

## 1. Defender building blocks
| Workload | Tables | Pivot keys |
|---|---|---|
| Alerts (all products) | `AlertInfo` (Title, Severity, Category, ServiceSource, DetectionSource, AttackTechniques), `AlertEvidence` (EntityType, EvidenceRole, DeviceName, AccountUpn, SHA1/SHA256, RemoteIP, RemoteUrl, NetworkMessageId, ProcessCommandLine) | join on `AlertId` |
| Endpoint (MDE) | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceLogonEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceInfo` | `DeviceId`/`DeviceName`, `InitiatingProcessId` + `InitiatingProcessCreationTime`, `SHA1`/`SHA256`, `AccountName`/`AccountSid` |
| Email (MDO) | `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents` | `NetworkMessageId`, `InternetMessageId`, `RecipientEmailAddress`, `SenderFromAddress` |
| Identity (MDI) | `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents`, `IdentityInfo` | `AccountUpn`, `AccountSid`, `DeviceName`, `IPAddress` |
| Cloud apps (MDA) | `CloudAppEvents` (ActionType, AccountObjectId, IPAddress, CountryCode, ISP, UserAgent, RawEventData, UncommonForUser, LastSeenForUser) | `AccountObjectId`, `IPAddress` |
| Entra sign-ins | `EntraIdSignInEvents`, `EntraIdSpnSignInEvents` | `AccountUpn`, `AccountObjectId`, `IPAddress`, `SessionId` |
Advanced hunting keeps **30 days** of data and uses `Timestamp`. Boolean columns return `True`/`False` in results.

## 2. Triage workflow for any Defender incident
1. **Read the incident**: title, severity, service sources, MITRE techniques, impacted assets, evidence verdicts, automated investigation (AIR) status and actions already taken (e.g., file quarantined, email ZAPped, attack disruption). Record what was **already remediated automatically** (check `DisruptionAndResponseEvents` if attack disruption fired).
2. **Dedup**: other open incidents/alerts with the same title + device/user (library D1), plus the XSOAR duplicate query.
3. **Scope**: list all evidence entities (library D2). For each device: process tree around alert time (D4). For each user: sign-ins (Entra skill) and cloud activity (D12).
4. **Prevalence**: is the file/URL/IP seen on other devices or mailboxes (D5, D9)?
5. **Verdict + actions** (see section 5).

## 3. Playbooks by alert type
### 3.1 Malware / suspicious file (MDE)
- Was it **blocked/quarantined** or just detected? (`DeviceEvents` ActionType like `AntivirusDetection`, `AntivirusReport`; alert detection status.) Prevented with no execution = usually Benign TP, close after confirming no persistence.
- Did it **execute**? `DeviceProcessEvents` where `SHA1`/`SHA256` match. Look at the parent process (download from browser? Outlook attachment? USB?).
- Look for follow-on actions: network connections from the process (D6), files dropped (D7), persistence (registry Run keys, scheduled tasks, services) (D8).
- Prevalence: hash on other devices (D5).
- **Escalate** if executed and made outbound connections, created persistence, or appears on multiple devices.

### 3.2 Suspicious PowerShell / LOLBin / script
- Decode `-enc` payloads (`base64_decode_tostring`; PowerShell encoded commands are UTF-16LE, so the decoded output shows null bytes between characters; remove them for reading).
- Check parent chain: Office/Outlook/browser -> script host = initial access; `wmiprvse.exe`/`services.exe`/`psexesvc.exe` parent = remote execution / lateral movement.
- Check whether it's a known admin/IT tool (SCCM/Intune `IntuneManagementExtension`, RMM agents) before escalating. Document the reason.

### 3.3 Phishing / malicious email (MDO)
1. Get the message: `EmailEvents` by `NetworkMessageId` (D9): sender, `SenderFromDomain`, `SenderIPv4`, authentication (`AuthenticationDetails`: SPF/DKIM/DMARC), `ThreatTypes`, `DetectionMethods`, `DeliveryAction`, `DeliveryLocation`, `LatestDeliveryLocation`.
2. Blast radius: all recipients of the same sender/subject/URL/attachment hash (D10).
3. Post-delivery: was it ZAPped or removed? (`EmailPostDeliveryEvents` ActionType/ActionResult). Any ZAP `Error` = still in mailbox.
4. Clicks: `UrlClickEvents` for the URL/NetworkMessageId (D11). `ActionType == "ClickAllowed"` or `IsClickedThrough == true` = user reached the site.
5. If clicked: check sign-ins for that user right after (Entra skill E1/E2), device process activity after the click (D4), attachment execution (D7).
6. Verdict: Phish delivered + no clicks + removed = TP contained. Clicked + credential page = **potential compromise, escalate**. Attachment executed = **escalate**.

### 3.4 Suspicious inbox / forwarding rule (BEC)
Use `CloudAppEvents` ActionType in (`New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox`, `New-TransportRule`, `Set-TransportRule`) (D12). Red flags: forwarding to external address; rules that move/delete messages containing "invoice", "payment", "password", "security"; rule names like "." or ".."; creation from an uncommon ISP/country/user agent (compare 30-60d history, as in Microsoft's alert-grading playbook). Any of these: **escalate as BEC**.

### 3.5 Identity (MDI) - recon, credential theft, lateral movement
- `IdentityQueryEvents`: LDAP/SAMR/DNS enumeration from a workstation.
- `IdentityLogonEvents`: many failures (`ActionType == "LogonFailed"`), NTLM/Kerberos from unusual hosts, `LogonType` changes.
- `IdentityDirectoryEvents`: group membership changes, password resets, account enablement.
- Pass-the-hash / DCSync / Golden Ticket alerts = **escalate immediately**.

### 3.6 Lateral movement / remote execution (MDE)
`DeviceLogonEvents` with `LogonType` in ("RemoteInteractive","Network") from internal sources to many devices (D13). Plus `DeviceProcessEvents` with parents `wmiprvse.exe`, `wsmprovhost.exe`, `psexesvc.exe`.

### 3.7 Ransomware indicators
Mass file renames/modifications (`DeviceFileEvents` high volume `FileRenamed`/`FileModified` with new extensions), `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit /set recoveryenabled no`, `wmic shadowcopy delete`, ransom notes created. **ESCALATE IMMEDIATELY**. Don't wait to finish the investigation.

## 4. Deduplication in Defender
Defender already correlates alerts into incidents. L1 still checks:
- Same alert title on the same device/user that is open in another incident (D1). If yes, add to the existing incident / mark duplicate in XSOAR.
- Same email campaign (sender/subject/URL) producing one alert per recipient: treat as **one** phishing case with N recipients.
- Same hash on many devices: one outbreak case, not N incidents. Escalate the outbreak.

## 5. Verdict guidance (Defender classification values)
| Defender classification | Determination examples | Use when |
|---|---|---|
| True positive | Malware, Phishing, Compromised account, Malicious user activity, Multistaged attack | Malicious activity confirmed |
| Informational, expected activity | Security testing, Line-of-business application, Confirmed activity | Real activity, authorised (Benign TP) |
| False positive | Not malicious, Not enough data to validate, Other | Detection logic wrong |
Always write the reason and the evidence row(s) that support it.

## 6. Recommended response actions (L1 recommends; L2/IR approves)
Device: isolate device, run AV scan, collect investigation package, restrict app execution, stop & quarantine file. Email: soft/hard delete from mailboxes, block sender/domain/URL in Tenant Allow/Block List, submit to Microsoft. User: disable/revoke sessions, reset password (Entra skill). Indicators: add file/IP/URL indicator (block). Name the approver for each.

## 7. MITRE quick map
Phishing T1566.001/.002 · User Execution T1204 · PowerShell T1059.001 · Command shell T1059.003 · Signed binary proxy T1218 · Scheduled task T1053.005 · Registry Run keys T1547.001 · Remote services T1021 · WMI T1047 · Credential dumping T1003 · Email forwarding rule T1114.003 · Inhibit system recovery T1490 · Data encrypted for impact T1486.
