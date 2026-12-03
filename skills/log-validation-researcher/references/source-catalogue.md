# Source catalogue

> Reference file for the log-validation-researcher skill. Loaded on demand from LOG-VALIDATION-RESEARCHER-SKILL.md.

## 1. Which source answers which question
| Question | Go to |
|---|---|
| XSOAR query syntax, raw fields, time filters | XSOAR "How to search" page |
| XSOAR script/command arguments (SearchIncidentsV2, DBot*, CloseInvestigationAsDuplicate) | xsoar.pan.dev script reference |
| Defender advanced hunting table or column | Defender XDR schema table pages |
| Defender alert type: how to grade it | Defender alert-grading playbooks |
| Sentinel / Log Analytics table columns (SigninLogs, AuditLogs, SecurityEvent) | Azure Monitor table reference |
| Entra sign-in error code (AADSTS / ResultType) | Entra error-code reference + live lookup |
| KQL operator/function behaviour | Kusto query language reference |
| Splunk CIM field names / data model datasets | Splunk CIM data model reference |
| Splunk SPL command syntax | Splunk docs (search reference) |
| Splunk ES findings / investigations behaviour | Splunk ES 8 docs |
| CrowdStrike CQL syntax / functions | LogScale CQL reference |
| Falcon event names and fields (event_simpleName) | Falcon Events Data Dictionary (tenant login) |
| Falcon FQL filter fields | Falcon console FQL docs (tenant login) |
| Technique ID / name / detection ideas | MITRE ATT&CK |
| Copilot agent / skill limits | Microsoft Learn Copilot extensibility pages |

## 2. Official sources
### Cortex XSOAR
- How to search in Cortex XSOAR (Bleve/Lucene syntax, `raw*` exact fields, UTC, regex, `{me}`): https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/troubleshoot-and-reference/reference/how-to-search-in-cortex-xsoar
- XSOAR docs portal: https://cortex-docs.paloaltonetworks.com
- Developer & content reference (integrations, scripts, playbooks): https://xsoar.pan.dev/docs
- SearchIncidentsV2 (`query` overrides other filters; default `fromdate` 30 days; `limit` 100): https://xsoar.pan.dev/docs/reference/scripts/search-incidents-v2
- DBotFindSimilarIncidents (similarity on text/categorical/JSON fields): https://xsoar.pan.dev/docs/reference/scripts/d-bot-find-similar-incidents
- DBotFindSimilarIncidentsByIndicators (similarity by shared, rare indicators): https://xsoar.pan.dev/docs/reference/scripts/d-bot-find-similar-incidents-by-indicators
- CloseInvestigationAsDuplicate (`duplicateId`): https://xsoar.pan.dev/docs/reference/scripts/close-investigation-as-duplicate
- FindSimilarIncidents (deprecated; background only): https://xsoar.pan.dev/docs/reference/scripts/find-similar-incidents

### Microsoft Defender XDR (advanced hunting)
- Product docs root: https://learn.microsoft.com/defender-xdr
- Schema tables overview: https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables
- Schema naming changes: https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes
- AlertInfo: https://learn.microsoft.com/defender-xdr/advanced-hunting-alertinfo-table
- AlertEvidence: https://learn.microsoft.com/defender-xdr/advanced-hunting-alertevidence-table
- DeviceProcessEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table
- EmailEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table
- UrlClickEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-urlclickevents-table
- CloudAppEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-cloudappevents-table
- IdentityLogonEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-identitylogonevents-table
- EntraIdSignInEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table
- EntraIdSpnSignInEvents: https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidspnsigninevents-table
- Hunt across devices, emails, apps and identities: https://learn.microsoft.com/defender-xdr/advanced-hunting-query-emails-devices
- Migrate from MDE schema (AlertInfo/AlertEvidence joins): https://learn.microsoft.com/defender-xdr/advanced-hunting-migrate-from-mde
- Alert grading - inbox manipulation rules: https://learn.microsoft.com/defender-xdr/alert-grading-playbook-inbox-manipulation-rules
- Alert grading - inbox forwarding rules: https://learn.microsoft.com/defender-xdr/alert-grading-playbook-inbox-forwarding-rules
- Alert grading - email forwarding: https://learn.microsoft.com/defender-xdr/alert-grading-playbook-email-forwarding
- Investigate users/identities: https://learn.microsoft.com/defender-xdr/investigate-users
- Defender for Endpoint: https://learn.microsoft.com/defender-endpoint
- Defender for Office 365: https://learn.microsoft.com/defender-office-365
- Defender for Identity: https://learn.microsoft.com/defender-for-identity
- Defender for Cloud Apps: https://learn.microsoft.com/defender-cloud-apps

### Microsoft Entra ID & Sentinel
- Entra docs root: https://learn.microsoft.com/entra
- Entra authentication & authorization error codes (AADSTS): https://learn.microsoft.com/entra/identity-platform/reference-error-codes
- Live error-code lookup: https://login.microsoftonline.com/error
- SigninLogs table: https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs
- AADNonInteractiveUserSignInLogs table: https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs
- Azure Monitor docs (all Log Analytics tables): https://learn.microsoft.com/azure/azure-monitor
- Microsoft Sentinel docs: https://learn.microsoft.com/azure/sentinel
- Sentinel data lake sample KQL (brute force, travel, privilege, baselines): https://learn.microsoft.com/azure/sentinel/datalake/kql-sample-queries
- KQL language reference: https://learn.microsoft.com/kusto/query

### Splunk
- Splunk docs root: https://help.splunk.com/en
- CIM - Authentication data model: https://help.splunk.com/en/splunk-enterprise/common-information-model/6.1/data-models/authentication
- CIM - Endpoint data model: https://help.splunk.com/en/splunk-enterprise/common-information-model/6.1/data-models/endpoint
- For other CIM models (Network_Traffic, Web, Email, Change), use the same path with the model name; confirm with search on help.splunk.com.
- ES 8 findings: search help.splunk.com for "Monitor your security operations center with findings".

### CrowdStrike
- CQL syntax quick reference: https://library.humio.com/crowdstrike-query-language/syntax.html
- CQL functions: https://library.humio.com/crowdstrike-query-language/functions.html
- CQL root: https://library.humio.com/crowdstrike-query-language
- Falcon telemetry tutorial package (event_simpleName basics): https://library.humio.com/integrations/integrations-crowdstrike-fltr-tutorial.html
- CrowdStrike tech hub (NG-SIEM how-tos): https://www.crowdstrike.com/en-us/tech-hub
- Falcon console docs (Events Data Dictionary, FQL, Alerts API) need tenant login: https://falcon.crowdstrike.com/documentation (US-1; other clouds use their own host). These are the definitive source for event fields. Tell the analyst to check there, or use an uploaded PDF copy if knowledge includes one.

### MITRE ATT&CK
- Enterprise matrix: https://attack.mitre.org/matrices/enterprise
- Techniques index: https://attack.mitre.org/techniques
- Site root: https://attack.mitre.org

### Microsoft Copilot (agent maintenance)
- Skills in declarative agents: https://learn.microsoft.com/microsoft-365/copilot/extensibility/declarative-agent-skills
- Declarative agent best practices: https://learn.microsoft.com/microsoft-365/copilot/extensibility/declarative-agent-best-practices
- Agent Builder knowledge sources: https://learn.microsoft.com/microsoft-365/copilot/extensibility/agent-builder-add-knowledge

### Internal sources (highest authority for environment facts)
Client/MSSP runbooks and escalation contacts, asset and VIP lists, VPN/egress IP ranges, approved admin tools, pentest schedules, XSOAR custom field list, Splunk index/sourcetype inventory, sanitised past reports. Internal runbooks **override** generic vendor guidance for escalation, severity and SLAs. Never mix clients' data.
