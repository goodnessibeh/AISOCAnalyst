# Syslog, CEF and ASIM Parsing

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Syslog & CEF Parsing

> Full parsing patterns, facility codes, and ASIM details: see `references/syslog_parsing.md`

### Linux Syslog Quick Patterns

```kql
// SSH authentication failures
Syslog
| where TimeGenerated > ago(24h)
| where Facility == "auth" or Facility == "authpriv"
| where SyslogMessage has "Failed password"
| parse SyslogMessage with * "Failed password for " User " from " SourceIP " port " *

// Sudo usage
Syslog
| where ProcessName == "sudo"
| parse SyslogMessage with * "USER=" TargetUser " ; COMMAND=" Command

// Firewall blocks (iptables/nftables)
Syslog
| where SyslogMessage has "BLOCKED" or SyslogMessage has "DROP"
| parse SyslogMessage with * "SRC=" SrcIP " DST=" DstIP " " * "DPT=" DstPort " " *
```

### CEF Parsing

```kql
// CEF is already parsed into CommonSecurityLog columns
CommonSecurityLog
| where DeviceVendor == "Palo Alto Networks"
| where Activity has "TRAFFIC"
| project TimeGenerated, SourceIP, DestinationIP, DestinationPort,
          DeviceAction, ApplicationProtocol, SentBytes, ReceivedBytes

// Map CEF severity to readable
| extend SeverityName = case(
    LogSeverity == 10, "Critical",
    LogSeverity >= 7, "High",
    LogSeverity >= 4, "Medium",
    LogSeverity >= 1, "Low",
    "Informational"
  )
```

### ASIM Parser Usage

```kql
// Use ASIM for vendor-agnostic queries
_Im_Authentication(starttime=ago(1h), eventresult="Failure")
| summarize FailureCount = count() by TargetUsername, SrcIpAddr
| where FailureCount > 10

// ASIM DNS for any source
_Im_Dns(starttime=ago(24h))
| where DnsQuery has_any ("malware.com", "c2server.net")
```

