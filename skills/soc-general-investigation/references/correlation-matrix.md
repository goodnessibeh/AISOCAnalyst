# Correlation Matrix - incident type -> sources -> query IDs

Query IDs refer to the libraries in other skills:
- XSOAR: xsoar-incident-search-dedup section 2 (dedup queries)
- Splunk: `splunk-spl-investigation/references/spl-query-library.md` (A*, E*, N*, M*, W*, C*)
- Entra: `entra-defender-investigation/references/entra-kql-library.md` (E1-E14)
- Defender: `entra-defender-investigation/references/defender-kql-library.md` (D1-D15)
- CrowdStrike: `crowdstrike-falcon-investigation/references/cql-query-library.md` (Q1-Q15)

Order = run top to bottom. Stop and escalate as soon as an escalation trigger is met.

## Phishing / malicious email
| # | Question | Query |
|---|---|---|
| 1 | Already tracked? | XSOAR phishing campaign query; Defender D1 |
| 2 | What is the message (auth results, verdict, delivery)? | Defender D9 |
| 3 | Who else got it? Was it removed? | Defender D10; Splunk M1 (if a mail gateway sits in front of M365) |
| 4 | Who clicked? | Defender D11; Splunk M2 (proxy) |
| 5 | Did clickers' accounts get used? | Entra E1/E2 per clicker (window: click -> +24h) |
| 6 | Did an attachment run? | Defender D7/D4 or CrowdStrike Q13/Q1 on recipient hosts |
| 7 | Mailbox persistence? | Defender D12 |
Escalate: any credential submission, attachment execution, post-click sign-in anomaly, inbox rule, or >= 10 recipients with clicks.

## Account compromise / risky sign-in / impossible travel / MFA fatigue
| # | Question | Query |
|---|---|---|
| 1 | Already tracked? | XSOAR user query |
| 2 | Sign-in history & baseline | Entra E1, E2 |
| 3 | MFA fatigue pattern? | Entra E3 |
| 4 | Token/session theft? | Entra E12 |
| 5 | Risk signals | Entra E9 |
| 6 | What did the session do? | Entra E6, E7, E8; Defender D12 |
| 7 | Same IP elsewhere? | Entra E14; Splunk N1 / A5 |
| 8 | User's device healthy? | Defender D3 / CrowdStrike Q1 (infostealer -> session theft) |
Escalate: success after MFA denials, new MFA method or inbox rule after the risky sign-in, token reuse from 2 countries, privileged user.

## Password spray / brute force
| # | Question | Query |
|---|---|---|
| 1 | Scope by IP | Entra E4; Splunk A2 |
| 2 | Scope by user | Entra E5; Splunk A1 |
| 3 | Any success? | Entra E4 follow-up; Splunk A3 |
| 4 | On-prem / VPN too? | Splunk A1/A3 (Windows, VPN); CrowdStrike Q11 |
| 5 | Legacy auth used? | Entra E13 |
Escalate: any success or "password correct" code from the attacking IP; privileged target.

## Malware / EDR detection
| # | Question | Defender (MDE) | CrowdStrike |
|---|---|---|---|
| 1 | Already tracked / repeated? | D1 + XSOAR host/hash | Q9 + XSOAR |
| 2 | Process tree | D4 | Q1, Q2 |
| 3 | Network / DNS from process | D6 | Q3, Q10 |
| 4 | Files dropped | D7 | Q1 (NewExecutableWritten) |
| 5 | Persistence | D8 | Q5 |
| 6 | Prevalence | D5 | Q4 |
| 7 | Same IOC in network logs | Splunk N1/N2 | Splunk N1/N2 |
| 8 | User sign-ins (infostealer) | Entra E1 | Entra E1 |
Escalate: executed + C2/persistence, >1 host, credential theft, server/DC/VIP.

## Suspicious script / LOLBin / encoded PowerShell
Defender D4 -> D6 -> D7; CrowdStrike Q6/Q12/Q13 -> Q2 -> Q3; Splunk E2/E3. Check the parent origin (email/browser), then prevalence of the command line (Q4 / D5 pattern).

## Lateral movement / remote execution
Splunk A8, E5; Defender D13; CrowdStrike Q7; MDI IdentityLogonEvents. Then EDR on the **source** host (how did the attacker get there?) and each **destination** (what ran?).

## C2 / beaconing / threat-intel IOC hit
Splunk N1, N2, N3 (find src hosts) -> Defender D6 / CrowdStrike Q8, Q10 (find the process) -> process tree. KQL IOC sweep in kql-sentinel-specialist section 6.

## Data exfiltration
Splunk N4, W1; Defender CloudAppEvents (FileDownloaded/FileUploaded/FileSyncDownloadedFull); DeviceFileEvents archives (kql hunting.md "Large file staging"); Entra E1 for the user.

## Privilege escalation / role / OAuth / app credential
Entra E10, E8, E11; Splunk A6, A7 (on-prem AD). Then actor sign-ins E1 (was the actor compromised?).

## Ransomware
Defender D14 / CrowdStrike Q14 -> D5/Q4 (spread) -> D13/Q7 (accounts used). **Escalate first, investigate in parallel.**
