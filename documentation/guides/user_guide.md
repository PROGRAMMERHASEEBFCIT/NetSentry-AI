# NetSentry AI — User Guide

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Introduction

NetSentry AI is a Linux desktop application for local network
monitoring, security analysis and AI-assisted cybersecurity
intelligence.

This guide explains how to operate the application and
interpret its network observations responsibly.

## 2. Launching the Application

Open your Linux application menu and search for NetSentry AI.

Alternatively, launch the application from its installation
directory:

```bash
bash scripts/launch_netsentry.sh
```

The launcher prepares the optional local AI service and
starts the graphical interface.

## 3. Application Interface

NetSentry AI contains seven integrated pages.

| Page              | Purpose                                    |
| ----------------- | ------------------------------------------ |
| Dashboard         | Monitoring overview and network statistics |
| Network Analytics | Detailed traffic and protocol analysis     |
| Security Center   | Security indicators and detection results  |
| AI Assistant      | Interactive cybersecurity intelligence     |
| History           | Previously recorded monitoring sessions    |
| Reports           | Security report preview and export         |
| Settings          | Monitoring and detection configuration     |

## 4. Starting a Monitoring Session

### Step 1 — Select a Network Interface

Choose an active network interface from the monitoring panel.

Common Linux interface names include:

| Interface Prefix | Typical Meaning                     |
| ---------------- | ----------------------------------- |
| wl               | Wireless network interface          |
| en               | Ethernet network interface          |
| eth              | Traditional Ethernet interface name |

Interface names vary between computers.

### Step 2 — Select Capture Duration

Choose the desired monitoring duration.

The default duration is 10 seconds.

Supported capture durations range from 1 to 300 seconds.

Longer monitoring sessions may collect more packets and
require additional processing time and storage.

### Step 3 — Start Monitoring

Select the Start Monitoring control.

Confirm that you are authorized to monitor the selected
network interface.

The application performs packet capture, network analysis,
security detection, database storage and report generation.

### Step 4 — Review Results

Wait for the monitoring session to complete.

The application refreshes its network statistics,
security findings and historical information.

## 5. Dashboard

The Dashboard provides a high-level overview of the
latest monitoring session.

Available information includes network traffic statistics,
packet counts, protocol distribution and security indicators.

### Interpreting Dashboard Metrics

| Metric                | Meaning                                 |
| --------------------- | --------------------------------------- |
| Total Packets         | Number of captured network packets      |
| Total Traffic         | Sum of captured frame lengths           |
| Protocol Distribution | Observed protocol classifications       |
| Security Alerts       | Number of generated heuristic findings  |
| Security Status       | Summary of configured threshold results |

A high packet count does not necessarily indicate
malicious activity.

Similarly, zero alerts does not establish that the
network is secure.

## 6. Network Analytics

The Network Analytics page provides more detailed
information about captured traffic.

### Protocol Analysis

Common protocol classifications include:

| Protocol | Typical Purpose                          |
| -------- | ---------------------------------------- |
| TCP      | Reliable transport communication         |
| UDP      | Connectionless transport communication   |
| DNS      | Domain name resolution                   |
| TLS      | Encrypted communication                  |
| ICMP     | Network diagnostics and control messages |
| ARP      | Local IPv4 address resolution            |

The displayed protocol classification may represent
different layers of the network protocol stack.

Protocol counts should therefore be interpreted in
the context of the displayed analysis.

### IPv4 and IPv6 Analysis

The application distinguishes IPv4, IPv6 and non-IP
network traffic.

Traffic direction is classified using the local addresses
identified before the monitoring session.

### Traffic Direction

| Classification | Meaning                                           |
| -------------- | ------------------------------------------------- |
| Incoming       | Destination matches a known local address         |
| Outgoing       | Source matches a known local address              |
| Other          | Neither address matches the known local addresses |

When both endpoints match local addresses, the source
match takes precedence in the current implementation.

### DNS Analysis

DNS statistics can include:

- Total observed DNS queries
- Unique queried domain names
- Frequently queried domains
- DNS query types

DNS observations do not provide complete browsing history.

Background applications, cached records, encrypted DNS
and other factors affect what can be observed.

### Port Analysis

The application summarizes observed TCP and UDP
destination ports.

Port numbers may suggest commonly associated services,
but they do not independently prove which application
or service generated the traffic.

## 7. Security Center

The Security Center displays findings produced by
the configurable security detection engine.

### Supported Security Indicators

| Indicator                 | Default Detection Condition                                        |
| ------------------------- | ------------------------------------------------------------------ |
| High ICMP Proportion      | Greater than 25 percent                                            |
| Potential Port Scan       | At least 10 distinct destination ports per source-destination pair |
| High DNS Query Frequency  | At least 20 queries for a domain                                   |
| Unusually Long DNS Domain | Greater than 100 characters                                        |
| High DNS Label Count      | Greater than 7 labels                                              |

### Alert Interpretation

The current detection engine primarily produces
Informational and Low severity findings.

These findings identify traffic characteristics
that may deserve additional investigation.

They are not definitive evidence of an attack.

### Recommended Investigation

When a finding appears:

1. Review the alert description.
2. Examine the supporting network statistics.
3. Consider legitimate explanations.
4. Compare with previous monitoring sessions.
5. Inspect the relevant capture using Wireshark if needed.
6. Avoid making conclusions without sufficient evidence.

## 8. AI Assistant

The AI Assistant provides interactive network intelligence
and general cybersecurity explanations.

The assistant combines deterministic factual processing
with an optional locally hosted language model.

### Current Network Questions

Example questions:

- How many packets were captured?
- What is the dominant network protocol?
- How many security alerts were detected?
- What are the configured detection thresholds?
- How many DNS queries were observed?

### Historical Questions

Example questions:

- How many monitoring sessions have been recorded?
- How many unique captures are available?
- What changed between the latest two monitoring sessions?
- Compare TCP protocol counts.

### General Cybersecurity Questions

Example questions:

- What is a firewall?
- What is DNS?
- What is TCP?
- What is encryption?
- What is phishing?
- What is a VPN?

General questions may require the local language model.

### Response Sources

| Response Source           | Meaning                                                   |
| ------------------------- | --------------------------------------------------------- |
| Deterministic Engine      | Answer derived directly from supported current statistics |
| Historical Factual Engine | Answer derived from historical monitoring records         |
| Local AI Model            | Generated natural-language explanation                    |
| Factual Fallback          | Verified information returned after AI response rejection |

### AI Availability

Supported factual questions can operate without
a running language model.

Generative responses require Ollama and the
qwen2.5:3b model.

### AI Response Reliability

AI-generated explanations may contain inaccuracies.

The application performs selected rule-based validation
checks but cannot guarantee that every response is correct.

Important cybersecurity conclusions should be verified
against the underlying network evidence.

## 9. History

The History page displays previously recorded
monitoring sessions.

Historical information is stored locally using SQLite.

Available historical information includes:

- Monitoring timestamps
- Capture filenames
- Packet counts
- Captured traffic volume
- Security alert counts
- Security status
- Protocol statistics
- Session comparisons

Historical comparisons can help identify differences
between recorded monitoring sessions.

However, different capture durations and network
conditions may affect the results.

Historical comparisons should not be interpreted
as normalized traffic rates or long-term trends.

## 10. Reports

The Reports page provides access to the latest
structured network security report.

### JSON Export

JSON reports are suitable for:

- Structured data storage
- Programmatic processing
- Technical analysis
- Integration with other tools

Select the JSON export control and choose a destination.

### PDF Export

PDF reports are suitable for:

- Human-readable security summaries
- Academic documentation
- Technical presentations
- Authorized sharing

Select the PDF export control and choose a destination.

The generated report may contain network statistics,
protocol information, DNS observations, security
findings and recommendations.

Reports do not constitute professional security
certification or proof that a network is secure.

### Report Confidentiality

Exported reports may contain sensitive network information.

Review and redact private information before sharing
reports publicly.

## 11. Settings

The Settings page allows users to configure monitoring
and security detection parameters.

### Default Configuration

| Setting                 |        Default |
| ----------------------- | -------------: |
| Capture Duration        |     10 seconds |
| ICMP Threshold          |     25 percent |
| Port Scan Threshold     |       10 ports |
| DNS Frequency Threshold |     20 queries |
| DNS Length Threshold    | 100 characters |
| DNS Label Threshold     |       7 labels |

### Changing Settings

1. Open the Settings page.
2. Modify the desired configuration values.
3. Save the settings.
4. Start a new monitoring session.

Updated detection thresholds apply to future
monitoring sessions.

Previously generated reports and historical records
are not automatically recalculated.

### Restoring Defaults

Use the restore defaults control to return to the
application's standard configuration.

Detection thresholds are experimental and should
be adjusted carefully.

A lower threshold may increase false positives.

A higher threshold may cause relevant activity
to remain undetected.

## 12. Recommended Monitoring Workflow

```mermaid
flowchart TD

    A["Launch NetSentry AI"] --> B["Select Authorized Interface"]
    B --> C["Configure Capture Duration"]
    C --> D["Start Monitoring"]
    D --> E["Review Dashboard"]
    E --> F["Inspect Network Analytics"]
    F --> G["Review Security Findings"]
    G --> H["Ask AI Assistant Questions"]
    H --> I["Compare Historical Sessions"]
    I --> J["Export Report if Required"]
```

For routine analysis, begin with a short monitoring
session and inspect the resulting statistics.

Increase monitoring duration only when necessary.

## 13. Understanding Security Status

### No Thresholds Exceeded

None of the configured heuristic detection conditions
were exceeded during the analyzed session.

This does not guarantee network security.

### Security Findings Require Review

One or more configured detection conditions were met.

The findings should be investigated in context.

They do not automatically indicate malicious activity.

### Insufficient Evidence

Available monitoring information is insufficient
for a meaningful security assessment.

The application should not invent observations when
monitoring data is unavailable.

## 14. Local Data Storage

NetSentry AI stores runtime information inside its
installation directory.

| Location              | Contents                        |
| --------------------- | ------------------------------- |
| network_capture/      | Captured network traffic        |
| reports/              | Generated security reports      |
| database/netsentry.db | Historical monitoring records   |
| config/settings.json  | Application settings            |
| logs/                 | Application and AI service logs |

Capture files accumulate over time.

Users should periodically review available storage
and manage obsolete captures responsibly.

Do not delete or modify the database while the
application is running.

## 15. Closing the Application

Close NetSentry AI using the normal window controls.

The application may prevent closing while monitoring
or AI processing is active.

Allow the current operation to finish before closing.

The local Ollama service may continue running after
the graphical application closes.

This behavior allows the service to be reused during
future application launches.

## 16. Recommended Security Practices

- Monitor only authorized network traffic.
- Run the application as a normal user.
- Preserve operating system security protections.
- Protect capture files and exported reports.
- Avoid publishing private IP addresses or DNS observations.
- Verify important AI-generated conclusions.
- Investigate alerts using additional evidence.
- Maintain sufficient available storage.
- Keep system dependencies updated.

## 17. Current Application Limitations

- Monitoring operates through time-limited sessions.
- Detection is based on configurable heuristic rules.
- Continuous enterprise monitoring is not implemented.
- Encrypted application payloads are not decrypted.
- DNS observations do not establish complete browsing history.
- Historical comparisons do not establish long-term trends.
- AI-generated explanations may contain inaccuracies.
- Capture retention requires manual management.
- Cross-machine compatibility remains unverified.

## 18. Additional Documentation

- [Installation Guide](installation.md)
- [Troubleshooting Guide](troubleshooting.md)
- [Uninstallation Guide](uninstallation.md)
- [System Architecture](../architecture/system_architecture.md)
- [Monitoring Pipeline](../architecture/monitoring_pipeline.md)
- [Hybrid AI Architecture](../architecture/ai_architecture.md)

## 19. Responsible Usage

NetSentry AI is intended for educational research,
authorized network monitoring and defensive
cybersecurity analysis.

It assists users in understanding network observations
but does not replace professional security judgment,
comprehensive security auditing or enterprise
intrusion detection systems.
