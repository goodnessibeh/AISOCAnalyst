# Deep-Dive Catalogue by Incident Type

Each line: Priority · question · query (skill library ID) · what changes if positive. Libraries: Entra E*, Defender D* (entra-defender-investigation); CrowdStrike Q* (crowdstrike-falcon-investigation); Splunk A/E/N/M/W/C* (splunk-spl-investigation); XSOAR (xsoar-incident-search-dedup).

## Phishing / credential harvesting
- P1 · Who clicked or clicked through? · D11, Splunk M2 · each clicker becomes an account-compromise investigation
- P1 · Did any clicker sign in from a new IP/ASN within 24h of the click? · E1, E2 · compromise likely; escalate
- P1 · Is it AiTM (session cookie theft)? Same SessionId from two IPs/countries, sign-in from hosting ASN with MFA satisfied · E12, E1 · token revocation required, password reset alone is not enough
- P2 · Was the message removed from all mailboxes (ZAP success)? · D10 PostActions · if not, request purge
- P2 · Other campaigns from the same sender infrastructure (SenderIPv4, domain age, lookalike domain) · D10 by SenderIPv4 · broaden block
- P2 · Any inbox/forwarding rule or OAuth consent by recipients · D12, E8 · BEC persistence
- P3 · Why did it pass filtering (SPF/DKIM/DMARC pass? allow-listed? new domain?) · D9 AuthenticationDetails · tuning / TABL block

## Account compromise / risky sign-in / MFA fatigue
- P1 · Post-sign-in actions: MFA method added, inbox rule, consent, role change, mass download · E6, E7, E8, D12, CloudAppEvents · persistence → High/Critical
- P1 · Token reuse / session from multiple countries · E12 · AiTM / token theft
- P1 · Is the user privileged or VIP? · IdentityInfo / client asset list · severity override
- P2 · Same IP against other users · E14 · campaign scope
- P2 · User's device infected (infostealer)? · D3 / Q1, Q4 · device remediation required
- P2 · First appearance of the attacker IP in the tenant (30d) · E14 with 30d · dwell time
- P3 · CA gap: was MFA required? device compliance required? legacy auth allowed? · E1 (AuthenticationRequirement, ClientAppUsed), E13 · policy recommendation

## Password spray / brute force
- P1 · Any success / password-correct codes from attacking IPs · E4 follow-up, Splunk A3 · compromise
- P1 · Locked-out privileged accounts (availability impact) · E5 (50053) · notify IAM
- P2 · Attacker infrastructure (ASN, hosting, Tor, proxy) and its other activity · E14, Splunk N1 · block at CA/firewall
- P2 · Valid usernames targeted (50126 vs 50034 ratio) → user enumeration success · E4 · user list leaked?
- P3 · Legacy protocol exposure · E13 · block legacy auth

## Malware / EDR detection
- P1 · Did it execute and do anything (children, network, files)? · D4/D6/D7, Q2/Q3/Q10 · contained vs active
- P1 · Persistence created? · D8, Q5 · re-infection risk
- P1 · Credential access (LSASS access, SAM/SECURITY hive dump, browser credential theft)? · D4/Q1 command lines · reset credentials of logged-on users
- P2 · Prevalence: same hash/command on other hosts · D5, Q4, Splunk E4 · outbreak
- P2 · Infection vector: email attachment, download (FileOriginUrl), USB, lateral · D7, D9/D10, Q13 · scope upstream
- P2 · C2 destinations and other hosts contacting them · D6/Q3 → Splunk N1/N2, Q8 · more infected hosts
- P3 · Why wasn't it prevented (detect-only policy, exclusion, outdated sensor)? · DeviceInfo D15 / Falcon prevention policy · control gap

## Suspicious script / LOLBin
- P1 · Decode the payload; is it a download cradle? · D4/Q6 + base64 decode · fetch URL becomes IOC → sweep
- P1 · Parent origin (Office, browser, WMI, PsExec)? · D4/Q2 · initial access vs lateral movement
- P2 · Same command-line pattern elsewhere · D5-style pattern / Q4 pattern · scope
- P3 · Is it a known IT script? Confirm with the client's IT team · — · Benign TP & tuning

## Lateral movement
- P1 · Source host of the movement: how was it compromised? · EDR on source (D4/Q1) · find patient zero
- P1 · What ran on each destination? · D4/Q1 per host · scope
- P1 · Which credentials were used and where else? · D13, Q7, Splunk A8 · reset + scope
- P2 · Admin share / remote service creation (7045, PsExec, WMI) · Splunk E5, Q12 · technique confirmation
- P3 · Tiering violations (admin creds on workstations) · Q7/D13 · hardening

## C2 / beaconing / TI hit
- P1 · Which process made the connection? · D6/Q10 · move to malware deep dive
- P1 · Data volume out (exfil over C2?) · Splunk N4 · Critical override if exfil
- P2 · First contact time (dwell) and all hosts contacting the destination · Splunk N1 30d, Q8 · scope
- P3 · Is the TI indicator reliable/fresh? (shared hosting/CDN IP = high FP rate) · TI platform · tune

## Data exfiltration
- P1 · What data, how much, to where? · Splunk N4/W1, CloudAppEvents FileDownloaded/FileUploaded · legal/privacy notification may be needed
- P1 · Is the user leaving / on notice (insider)? · HR via L2 · handle discreetly; don't alert the user
- P2 · Staging (archives created) before transfer · hunting.md "Large file staging", Q1 for 7z/rar · intent
- P3 · DLP policy gaps · — · recommendation

## Privilege / role / OAuth / app credential change
- P1 · Was the actor's session risky/compromised? · E1/E9 on actor · attacker-made change
- P1 · What did the new privilege do afterwards? · E6 on target · impact
- P2 · Other changes by the same actor/app in 30 days · E6/E8/E11 30d · scope
- P3 · Change-management ticket exists? · client ITSM · Benign TP if approved

## Ransomware
- P1 · Escalate first. Then: affected hosts list (D14/Q14 + mass file changes), accounts used (D13/Q7), spread vector (D5/Q4) · all in parallel with L2/IR
- P1 · Backups/shadow copies targeted? · D14/Q14 · recovery impact
- P2 · Data exfiltrated before encryption (double extortion)? · Splunk N4 · legal
