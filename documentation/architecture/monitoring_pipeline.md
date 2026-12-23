# NetSentry AI — Network Monitoring Pipeline

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Pipeline Overview

The monitoring pipeline transforms captured network traffic
into structured network statistics, security indicators,
historical records and exportable reports.

```mermaid
flowchart TD

    START(["Start Monitoring"])
    INPUT["Select Interface and Duration"]
    AUTH{"Monitoring Authorized?"}
    CONFIG["Load and Validate Settings"]
    IP["Identify Local IPv4 and IPv6 Addresses"]
    CAPTURE["Capture Traffic Using Dumpcap"]
    PCAP["Save Unique PCAPNG File"]
    CHECK{"Capture Contains Packets?"}

    START --> INPUT
    INPUT --> AUTH
    AUTH -->|No| CANCEL(["Cancel Monitoring"])
    AUTH -->|Yes| CONFIG
    CONFIG --> IP
    IP --> CAPTURE
    CAPTURE --> PCAP
    PCAP --> CHECK

    CHECK -->|No| ERROR["Report Capture Error"]
    CHECK -->|Yes| ANALYSIS

    subgraph ANALYSIS["Network Analysis"]
        PACKET["Packet and Protocol Analysis"]
        DNS["DNS Query Analysis"]
        PORT["TCP and UDP Port Analysis"]
    end

    ANALYSIS --> DETECTION

    subgraph DETECTION["Security Detection"]
        ICMP["ICMP Proportion Detection"]
        SCAN["Potential Port Scan Detection"]
        DNSSEC["DNS Security Detection"]
    end

    DETECTION --> COMBINE["Combine Statistics and Security Findings"]
    COMBINE --> VERIFY{"Packet Counts Consistent?"}

    VERIFY -->|No| ERROR
    VERIFY -->|Yes| DB["Store Monitoring Session in SQLite"]

    DB --> JSON["Save JSON Security Report"]
    JSON --> REFRESH["Refresh Application Pages"]

    REFRESH --> DASH["Dashboard"]
    REFRESH --> NETWORK["Network Analytics"]
    REFRESH --> SECURITY["Security Center"]
    REFRESH --> HISTORY["Historical Intelligence"]
    REFRESH --> AI["AI Assistant Context"]
    REFRESH --> REPORT["Report Preview"]

    REPORT --> EXPORT{"User Requests Export?"}
    EXPORT -->|JSON| JSONFILE["JSON Export"]
    EXPORT -->|PDF| PDFFILE["PDF Export"]

    REFRESH --> FINISH(["Monitoring Completed"])

    classDef start fill:#14532D,stroke:#4ADE80,color:#FFFFFF
    classDef capture fill:#164E63,stroke:#22D3EE,color:#FFFFFF
    classDef analysis fill:#1E3A8A,stroke:#60A5FA,color:#FFFFFF
    classDef detection fill:#7F1D1D,stroke:#F87171,color:#FFFFFF
    classDef storage fill:#581C87,stroke:#C084FC,color:#FFFFFF
    classDef decision fill:#78350F,stroke:#FBBF24,color:#FFFFFF

    class START,FINISH start
    class INPUT,CONFIG,IP,CAPTURE,PCAP capture
    class PACKET,DNS,PORT,COMBINE analysis
    class ICMP,SCAN,DNSSEC,ERROR detection
    class DB,JSON,JSONFILE,PDFFILE storage
    class AUTH,CHECK,VERIFY,EXPORT decision
```

## 2. Processing Stages

| Stage              | Responsibility                                           |
| ------------------ | -------------------------------------------------------- |
| Input Validation   | Validate interface and capture duration                  |
| Authorization      | Obtain user confirmation before monitoring               |
| Configuration      | Load monitoring and detection settings                   |
| Address Discovery  | Identify local IPv4 and IPv6 addresses                   |
| Packet Capture     | Collect authorized traffic using Dumpcap                 |
| Capture Storage    | Create a uniquely named PCAPNG file                      |
| Network Analysis   | Extract protocol, DNS and port statistics                |
| Security Detection | Evaluate configurable security thresholds                |
| Report Assembly    | Combine analysis and security findings                   |
| Data Verification  | Check consistency of captured and analyzed packet counts |
| Database Storage   | Save monitoring session and associated statistics        |
| Report Storage     | Save the latest structured JSON report                   |
| Interface Refresh  | Update application pages                                 |
| Report Export      | Generate JSON or PDF output on request                   |

## 3. Source Code Mapping

| Component               | Source File                        |
| ----------------------- | ---------------------------------- |
| Background Monitoring   | frontend/workers/capture_worker.py |
| Interface Discovery     | backend/interface_manager.py       |
| Packet Capture          | backend/capture_manager.py         |
| Capture Path Validation | backend/capture_path.py            |
| Packet Analysis         | backend/packet_analyzer.py         |
| DNS Analysis            | backend/dns_analyzer.py            |
| Port Analysis           | backend/port_analyzer.py           |
| ICMP Detection          | detection/icmp_detector.py         |
| Port Scan Detection     | detection/port_scan_detector.py    |
| DNS Detection           | detection/dns_detector.py          |
| Report Assembly         | backend/report_manager.py          |
| Database Storage        | database/db_manager.py             |
| Historical Analysis     | database/history_analyzer.py       |
| PDF Generation          | backend/pdf_generator.py           |
| Configuration           | backend/config_manager.py          |

## 4. Network Analysis Outputs

The network analysis engine produces:

- Total packet count
- Total captured frame bytes
- Protocol distribution
- IPv4 and IPv6 statistics
- Incoming, outgoing and other traffic classification
- Top destination addresses
- DNS query statistics
- TCP and UDP destination port statistics

Traffic direction classification depends on the local addresses
identified before the monitoring session.

## 5. Security Detection Outputs

The detection engine evaluates the captured traffic using
configurable heuristic rules.

| Security Indicator        | Default Threshold                                                  |
| ------------------------- | ------------------------------------------------------------------ |
| High ICMP Proportion      | Greater than 25 percent                                            |
| Potential Port Scan       | At least 10 distinct destination ports per source-destination pair |
| High DNS Query Frequency  | At least 20 queries for a domain                                   |
| Unusually Long DNS Domain | Greater than 100 characters                                        |
| High DNS Label Count      | Greater than 7 labels                                              |

Security findings may include an alert type, severity,
description and supporting detection evidence.

These findings do not establish that an attack has occurred.

## 6. Background Processing

The monitoring pipeline operates through a Qt background worker.

This separates packet capture and analysis from the main
graphical interface thread.

The worker communicates progress, completion and errors
through Qt signals.

The application prevents overlapping monitoring sessions
and restricts selected interface actions during capture.

## 7. Error Handling

The pipeline includes checks for:

- Invalid capture duration
- Invalid network interface
- Missing or unsupported capture files
- Packet capture failures
- TShark permission errors
- Empty captures
- Invalid configuration values
- Inconsistent packet counts
- Database and report generation failures

Database storage and JSON report storage are separate
operations. A report failure may therefore occur after
a monitoring session has already been saved.

## 8. Deployment Validation

The following results were observed during an isolated
release installation test on December 23, 2026.

| Metric                 |            Result |
| ---------------------- | ----------------: |
| Capture Duration       |        10 seconds |
| Captured Packets       |             2,146 |
| Captured Traffic       |   1,666,160 bytes |
| Average Capture Rate   | 214.6 packets/sec |
| Security Alerts        |                 0 |
| Database Session ID    |                 1 |
| JSON Report Generation |        Successful |
| Monitoring Pipeline    |            Passed |

These results describe one successful deployment test,
not a maximum throughput benchmark.

Zero alerts indicates that no configured detection
thresholds were exceeded during the session.

## 9. Security and Privacy

- Capture only authorized network traffic.
- Execute normal application operations without root privileges.
- Preserve restrictive capture file permissions.
- Maintain AppArmor protections where applicable.
- Store monitoring data locally.
- Exclude private runtime data from public releases.
- Treat exported reports as potentially sensitive information.

## 10. Current Limitations

- Monitoring uses time-limited capture sessions.
- Capture storage requires manual retention management.
- Detection rules may produce false positives and negatives.
- Multiple TShark analysis passes introduce processing overhead.
- Changes to local IP addresses during capture are not tracked.
- Encrypted application payloads are not decrypted.
- Database and report storage are not a single atomic operation.

## 11. Pipeline Status

The monitoring pipeline has been implemented and validated
in NetSentry AI version 1.0.0-rc1.

The diagram represents the logical processing stages rather
than an exact function-level execution trace.
