# NetSentry AI — System Architecture

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Architecture Overview

NetSentry AI uses a modular, layered architecture that separates
the graphical interface, network capture, traffic analysis,
security detection, persistent storage and artificial intelligence.

```mermaid
flowchart TB

    USER["User"]

    subgraph UI["Presentation Layer — PySide6"]
        DASH["Dashboard"]
        ANALYTICS["Network Analytics"]
        SECURITY["Security Center"]
        ASSISTANT["AI Assistant"]
        HISTORY["History"]
        REPORTS["Reports"]
        SETTINGS["Settings"]
    end

    subgraph WORKERS["Background Processing Layer"]
        CW["Capture Worker"]
        AW["AI Worker"]
    end

    subgraph CAPTURE["Network Capture Layer"]
        NIC["Network Interface"]
        DUMP["Dumpcap"]
        PCAP["PCAPNG File"]
        TSHARK["TShark"]
    end

    subgraph BACKEND["Network Analysis Layer"]
        PACKET["Packet Analyzer"]
        DNS["DNS Analyzer"]
        PORT["Port Analyzer"]
        CONFIG["Configuration Manager"]
    end

    subgraph DETECTION["Security Detection Layer"]
        ICMP["ICMP Detector"]
        SCAN["Port Scan Detector"]
        DNSSEC["DNS Security Detector"]
    end

    subgraph STORAGE["Reporting and Storage Layer"]
        RM["Report Manager"]
        JSON["JSON Security Report"]
        DB["SQLite Database"]
        HA["Historical Analyzer"]
        PDF["PDF Generator"]
    end

    subgraph AI["Hybrid Intelligence Layer"]
        CONTEXT["Intelligence Context"]
        ROUTER{"Factual Question?"}
        FACT["Deterministic Intelligence"]
        PROMPT["Prompt Builder"]
        OLLAMA["Ollama Local Service"]
        MODEL["Qwen 2.5 3B"]
        VALIDATOR["Response Validator"]
        FALLBACK["Factual Fallback"]
    end

    USER --> UI

    DASH --> CW
    ASSISTANT --> AW
    SETTINGS --> CONFIG

    CW --> DUMP
    NIC --> DUMP
    DUMP --> PCAP
    PCAP --> TSHARK

    TSHARK --> PACKET
    TSHARK --> DNS
    TSHARK --> PORT

    TSHARK --> ICMP
    TSHARK --> SCAN
    TSHARK --> DNSSEC

    CONFIG --> DETECTION

    PACKET --> RM
    DNS --> RM
    PORT --> RM

    ICMP --> RM
    SCAN --> RM
    DNSSEC --> RM

    RM --> JSON
    RM --> DB

    DB --> HA
    JSON --> PDF

    JSON --> DASH
    JSON --> ANALYTICS
    JSON --> SECURITY
    JSON --> REPORTS
    HA --> HISTORY
    PDF --> REPORTS

    AW --> CONTEXT
    JSON --> CONTEXT
    HA --> CONTEXT

    CONTEXT --> ROUTER

    ROUTER -->|Yes| FACT
    ROUTER -->|No| PROMPT

    PROMPT --> OLLAMA
    OLLAMA --> MODEL
    MODEL --> VALIDATOR

    VALIDATOR -->|Accepted| ASSISTANT
    VALIDATOR -->|Rejected| FALLBACK

    FACT --> ASSISTANT
    FALLBACK --> ASSISTANT

    classDef ui fill:#0F172A,stroke:#38BDF8,color:#FFFFFF
    classDef capture fill:#164E63,stroke:#22D3EE,color:#FFFFFF
    classDef backend fill:#1E3A8A,stroke:#60A5FA,color:#FFFFFF
    classDef security fill:#7F1D1D,stroke:#F87171,color:#FFFFFF
    classDef storage fill:#14532D,stroke:#4ADE80,color:#FFFFFF
    classDef ai fill:#581C87,stroke:#C084FC,color:#FFFFFF

    class DASH,ANALYTICS,SECURITY,ASSISTANT,HISTORY,REPORTS,SETTINGS ui
    class NIC,DUMP,PCAP,TSHARK capture
    class PACKET,DNS,PORT,CONFIG,CW,AW backend
    class ICMP,SCAN,DNSSEC security
    class RM,JSON,DB,HA,PDF storage
    class CONTEXT,ROUTER,FACT,PROMPT,OLLAMA,MODEL,VALIDATOR,FALLBACK ai
```

## 2. Architectural Layers

| Layer | Responsibility | Technology |
|---|---|---|
| Presentation | User interaction and visualization | PySide6, PyQtGraph |
| Background Processing | Capture and AI processing outside the main UI thread | QThread |
| Network Capture | Authorized packet collection | Dumpcap |
| Network Analysis | Protocol and traffic analysis | TShark, Python |
| Security Detection | Configurable heuristic detection | Python |
| Storage | Persistent monitoring records | SQLite, JSON |
| Reporting | Structured security reports | JSON, ReportLab |
| Artificial Intelligence | Factual and generative intelligence | Python, Ollama, Qwen |

## 3. Component Mapping

| Component | Source Directory |
|---|---|
| Desktop Interface | frontend/ |
| Background Workers | frontend/workers/ |
| Network Capture and Analysis | backend/ |
| Security Detection | detection/ |
| Historical Intelligence | database/ |
| Hybrid AI Engine | ai_engine/ |
| Installation and Deployment | scripts/ |
| Automated Testing | tests/ |

## 4. Architectural Design Principles

### Modularity

Application responsibilities are separated into independent
components to improve maintainability and extensibility.

### Separation of Concerns

Packet capture, network analysis, detection, reporting and
AI inference are implemented as separate responsibilities.

### Local Processing

Network analysis and AI inference are designed to operate
locally without requiring a paid cloud AI API.

### Least Privilege

Normal application execution does not require root privileges
after the required system permissions have been configured.

### Evidence-Grounded Intelligence

Supported factual questions are answered directly using
observed network statistics and historical records.

### Defensive Security

Detection results represent configurable security indicators
rather than definitive proof of malicious activity.

### Responsive Interface

Background workers perform capture and AI operations without
placing the entire processing workload on the main UI thread.

## 5. Security Boundaries

- Authorized network interfaces
- Restricted local capture directories
- Non-root application execution
- AppArmor access restrictions where applicable
- Local AI communication through a loopback endpoint
- Exclusion of private runtime data from release archives
- Rule-based validation of selected AI-generated claims

## 6. Architecture Limitations

- Monitoring currently operates through time-limited sessions.
- Detection is heuristic rather than signature-based or ML-based.
- AI response validation does not guarantee complete accuracy.
- Historical analysis does not establish long-term traffic trends.
- Capture retention requires manual management.
- Database and report writes are separate operations.
- Cross-machine compatibility remains unverified.

## 7. Architecture Status

The core architecture has been implemented and tested in
NetSentry AI version 1.0.0-rc1.

The release candidate passed 132 selected automated regression
tests and an isolated installation and monitoring test on the
development computer.

This diagram represents logical component relationships rather
than an exact function-level execution trace.
