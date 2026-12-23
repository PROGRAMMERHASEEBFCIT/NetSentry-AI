<div align="center">

<img src="assets/icons/netsentry-ai-256.png" width="140" alt="NetSentry AI Logo">

# NetSentry AI

### Local AI-Powered Network Security Intelligence

A privacy-focused network monitoring, automated security analysis and AI-assisted intelligence platform for Linux.

![Version](https://img.shields.io/badge/version-1.0.0--rc1-blue)
![Python](https://img.shields.io/badge/Python-3.14-blue)
![Platform](https://img.shields.io/badge/platform-Linux-orange)
![AI](https://img.shields.io/badge/AI-Local%20Inference-green)
![Tests](https://img.shields.io/badge/regression%20tests-132%20passed-brightgreen)
![Status](https://img.shields.io/badge/status-Release%20Candidate-yellow)

**Network Monitoring | Cybersecurity | Artificial Intelligence**

Developed by **Haseeb Sadiq**

</div>

---

## Overview

NetSentry AI is a Linux desktop application designed to simplify network traffic analysis and provide accessible, evidence-grounded security intelligence.

It combines packet capture, protocol analysis, rule-based security detection, historical analytics and locally hosted artificial intelligence within a unified graphical interface.

The platform transforms raw network observations into structured statistics, visual analytics, security findings and understandable explanations.

NetSentry AI complements Wireshark rather than replacing it.

## Key Features

| Feature              | Description                                           |
| -------------------- | ----------------------------------------------------- |
| Network Monitoring   | Automated, time-limited packet capture                |
| Protocol Analytics   | Network protocol distribution and traffic statistics  |
| IPv4 and IPv6        | Address analysis and traffic direction classification |
| DNS Intelligence     | DNS query and domain analysis                         |
| Port Analysis        | TCP and UDP destination port statistics               |
| Security Detection   | Configurable rule-based security indicators           |
| Local AI Assistant   | Natural-language cybersecurity explanations           |
| Factual Intelligence | Deterministic answers for supported network questions |
| Response Validation  | Rule-based checks for selected unsupported AI claims  |
| Historical Analytics | Monitoring session storage and comparison             |
| Report Generation    | Structured JSON and professional PDF exports          |
| Desktop Integration  | Standalone Linux application launcher                 |
| Privacy              | Local analysis without a paid cloud AI API            |

## Application Interface

NetSentry AI provides seven integrated application pages.

| Page              | Function                                           |
| ----------------- | -------------------------------------------------- |
| Dashboard         | Network statistics and monitoring overview         |
| Network Analytics | Protocol, traffic, DNS and port analysis           |
| Security Center   | Security indicators and detection results          |
| AI Assistant      | Interactive network and cybersecurity intelligence |
| History           | Historical monitoring sessions and comparisons     |
| Reports           | Security report preview and export                 |
| Settings          | Configurable monitoring and detection parameters   |

## Application Screenshots

> Screenshots demonstrate actual NetSentry AI functionality using synthetic network traffic.

### Dashboard

![Dashboard](documentation/screenshots/Dashboard.png)

### Network Analytics

![Network Analytics](documentation/screenshots/Network%20Analytics.png)

### Security Center

![Security Center](documentation/screenshots/Security%20Center.png)

### AI Security Assistant

![AI Security Assistant](documentation/screenshots/AI%20Security%20Assistant.png)

### Historical Analytics

![Historical Analytics](documentation/screenshots/History.png)

### Security Reports

![Security Reports](documentation/screenshots/Reports.png)

### Application Settings

![Application Settings](documentation/screenshots/Settings.png)

## System Architecture

```mermaid
flowchart TD
    A[Network Interface] --> B[Dumpcap Capture]
    B --> C[PCAPNG Capture File]
    C --> D[TShark Analysis]

    D --> E[Network Analytics]
    D --> F[Security Detection]

    E --> G[Report Manager]
    F --> G

    G --> H[JSON Security Report]
    G --> I[SQLite Database]

    H --> J[Intelligence Context]
    I --> J

    J --> K{Supported Factual Question?}
    K -->|Yes| L[Deterministic Intelligence]
    K -->|No| M[Local AI Model]

    M --> N[Response Validator]
    N -->|Accepted| O[Desktop Interface]
    N -->|Rejected| P[Factual Fallback]

    P --> O
    L --> O
    H --> O
    I --> O
    H --> Q[PDF Report]
```

## Hybrid Intelligence Architecture

NetSentry AI combines deterministic processing with generative AI.

### Deterministic Intelligence

Supported factual questions are answered directly using network statistics and historical records.

This reduces unnecessary model inference and prevents selected categories of numerical hallucination.

### Local Generative Intelligence

The application integrates Ollama with the Qwen 2.5 3B model to provide natural-language explanations and cybersecurity assistance.

AI inference is performed locally through a loopback API endpoint.

### Response Validation

Generated responses undergo rule-based validation designed to identify selected unsupported numerical claims and security conclusions.

When validation rejects a response, the application can return a factual fallback.

These controls reduce selected AI errors but do not eliminate hallucinations or guarantee response accuracy.

## Security Detection Engine

The current release implements configurable heuristic detectors.

| Detector                  | Default Threshold                                                  |
| ------------------------- | ------------------------------------------------------------------ |
| High ICMP Proportion      | Greater than 25 percent                                            |
| Potential Port Scan       | At least 10 distinct destination ports per source-destination pair |
| High DNS Query Frequency  | At least 20 queries for a domain                                   |
| Unusually Long DNS Domain | Greater than 100 characters                                        |
| High DNS Label Count      | Greater than 7 labels                                              |

Detection results are security indicators, not definitive proof of malicious activity.

Zero alerts does not guarantee that a network is secure.

## Technology Stack

| Technology         | Purpose                                 |
| ------------------ | --------------------------------------- |
| Python             | Core application development            |
| PySide6            | Desktop graphical interface             |
| PyQtGraph          | Data visualization                      |
| Wireshark / TShark | Packet and protocol analysis            |
| Dumpcap            | Network packet capture                  |
| Scapy              | Synthetic packet generation for testing |
| Ollama             | Local AI inference service              |
| Qwen 2.5 3B        | Language model                          |
| SQLite             | Historical monitoring database          |
| ReportLab          | PDF report generation                   |
| Bash               | Installation and application automation |
| AppArmor           | Linux mandatory access control          |
| SHA-256            | Release integrity verification          |

## Project Structure

```text
NetSentry-AI/
|
|-- ai_engine/       Hybrid intelligence and AI validation
|-- assets/          Application branding and icons
|-- backend/         Capture, analytics and reporting
|-- database/        SQLite storage and historical analytics
|-- detection/       Rule-based security detectors
|-- documentation/   Technical documentation
|-- frontend/        Desktop interface and background workers
|-- packaging/       Desktop integration template
|-- scripts/         Installation and release automation
|-- tests/           Synthetic captures and security tests
|
|-- requirements.txt
|-- version.py
|-- README.md
```

Runtime directories are initialized locally during installation or application execution.

## Performance and Validation

### Automated Regression Testing

| Test Suite                |      Passed |
| ------------------------- | ----------: |
| Network Analysis Pipeline |       20/20 |
| Security Detection        |       24/24 |
| Edge Case Handling        |       25/25 |
| Factual Intelligence      |       23/23 |
| AI Response Validation    |       16/16 |
| Historical Intelligence   |       24/24 |
| **Total**                 | **132/132** |

### Release Deployment Benchmark

Measured during an isolated installation test on December 23, 2026.

| Metric                       |   Observed Result |
| ---------------------------- | ----------------: |
| Capture Duration             |        10 seconds |
| Packets Processed            |             2,146 |
| Traffic Analyzed             |   1,666,160 bytes |
| Average Capture Rate         | 214.6 packets/sec |
| Security Alerts              |                 0 |
| Database Session Storage     |        Successful |
| JSON Report Generation       |        Successful |
| Automatic AI Service Startup |      0.52 seconds |

### AI Response Benchmark

| Question                          | Response Source      | Observed Time |
| --------------------------------- | -------------------- | ------------: |
| Packet count without capture data | Deterministic Engine |      0.229 ms |
| Network safety without evidence   | Deterministic Engine |      0.022 ms |
| Firewall definition               | Local AI Model       |  9.61 seconds |

### AI Performance Optimization

An optimized prompt-routing mechanism reduces unnecessary context for supported general cybersecurity questions.

| Metric                 | Before Optimization |        After Optimization |
| ---------------------- | ------------------: | ------------------------: |
| Firewall prompt length |    6,046 characters |            390 characters |
| Observed response time |       40.25 seconds | 2.73 seconds (warm model) |

The optimized prompt was approximately 93.55 percent shorter.

These are individual measurements from the tested environment, not guaranteed performance figures. The response-time comparison also reflects differences in model loading and generated response length.

AI latency depends on hardware, model loading, prompt length and generated response length.

## System Requirements

### Tested Environment

- Ubuntu 26.04.1 LTS, x86-64
- Intel Core i7-6700 processor
- 16 GB RAM
- Python 3.14.4
- Wireshark / TShark 4.6.4
- CPU-based local AI inference

### Recommended Configuration

- Linux desktop environment
- Quad-core processor or better
- 16 GB RAM
- At least 5 GB available storage for initial setup
- Additional storage for captures and reports
- Python 3.14 with virtual environment support
- TShark, Dumpcap, ip and flock
- Ollama and Qwen 2.5 3B for generative AI features

These recommendations are based on the development environment and have not been established as minimum hardware requirements.

### Storage Measurements

| Component                               | Approximate Size |
| --------------------------------------- | ---------------: |
| RC1 source archive before documentation |          139 KiB |
| Installed Python environment            |          822 MiB |
| Installed application before captures   |          823 MiB |
| Local AI model, stored separately       |           1.9 GB |

## Installation

### 1. Obtain the Source

Extract the release archive into a directory owned by your normal user account.

### 2. Prepare System Dependencies

Ensure Python 3.14 with virtual environment support, TShark, Dumpcap, ip and flock are installed.

Packet capture must be configured for authorized non-root access.

### 3. Prepare Local AI

Install Ollama using its official installation instructions.

With the Ollama service running, download the required model:

```bash
ollama pull qwen2.5:3b
```

The application launcher can automatically start the local AI service when the required software and model are available.

### 4. Install NetSentry AI

From the extracted project directory:

```bash
bash scripts/install.sh
```

The installer prepares the Python environment, application configuration, database and desktop integration.

### 5. Check System Compatibility

```bash
bash scripts/check_system.sh
```

### 6. Launch the Application

```bash
bash scripts/launch_netsentry.sh
```

Alternatively, launch NetSentry AI from the desktop application menu.

### AppArmor Compatibility

Systems with restrictive TShark AppArmor profiles may require a narrowly scoped read permission for the application's capture directory.

Do not disable AppArmor or run the entire application as root.

Installation success alone does not guarantee packet capture and analysis permissions.

## Usage

1. Launch NetSentry AI.
2. Select an authorized network interface.
3. Choose a capture duration.
4. Start monitoring.
5. Review network analytics and security indicators.
6. Ask questions using the AI Assistant.
7. Inspect historical monitoring sessions.
8. Export JSON or PDF security reports.

Only capture network traffic that you own or are explicitly authorized to monitor.

## Example AI Assistant Questions

- How many packets were captured?
- What is the dominant network protocol?
- Were any security alerts detected?
- What is ICMP?
- What is a firewall?
- How many monitoring sessions have been recorded?
- What changed between the latest two monitoring sessions?
- Is there sufficient evidence to assess network security?

Supported factual questions use deterministic intelligence where possible. Other questions may require the local AI model.

## Privacy and Security

NetSentry AI is designed around local network analysis and local AI inference.

- No paid cloud AI API is required.
- Packet captures remain local during normal application operation.
- Historical monitoring data is stored locally in SQLite.
- Selected network statistics are supplied to the local AI model.
- Runtime directories and sensitive files use restricted permissions.
- Private captures, databases, reports and logs are excluded from the source release.
- Administrative privileges are not required for normal application execution after system permissions are configured.

Initial dependency installation and AI model downloads require internet connectivity.

The privacy configuration of an independently running Ollama service must be verified separately.

Network captures may contain sensitive information and must be handled responsibly.

## Known Limitations

- The application currently uses time-limited monitoring sessions rather than continuous enterprise monitoring.
- Detection is heuristic and may produce false positives or negatives.
- Encrypted application payloads are not decrypted.
- DNS observations do not constitute complete browsing history.
- Local AI responses may still contain inaccuracies.
- Historical comparisons do not establish long-term traffic trends.
- Capture files require manual storage management.
- AppArmor configuration may require manual intervention.
- A nonfatal Qt desktop portal warning has been observed.
- Cross-machine and cross-distribution compatibility remain unverified.
- Comprehensive independent security auditing has not been performed.

## Development Roadmap

Potential future improvements include:

- Continuous network monitoring
- Real-time traffic visualization
- Machine learning-based anomaly detection
- Suricata IDS integration
- Network topology visualization
- Automated AI security briefings
- Threat intelligence integration
- Incident timeline and correlation
- Advanced historical analytics
- Improved deployment portability

These are proposed enhancements, not features of the current release.

## Development Status

NetSentry AI is currently at version **1.0.0-rc1**.

The release candidate has passed 132 selected automated regression tests and an isolated installation and end-to-end monitoring test on the development computer.

It is intended for educational, research and authorized network analysis purposes.

## Author

**Haseeb Sadiq**

Computer Science Student

Interests: Cybersecurity, Computer Networks, Linux, Cloud Computing and Artificial Intelligence.

## Documentation

### Architecture

- [System Architecture](documentation/architecture/system_architecture.md)
- [Network Monitoring Pipeline](documentation/architecture/monitoring_pipeline.md)
- [Hybrid AI Architecture](documentation/architecture/ai_architecture.md)

### User Guides

- [Installation Guide](documentation/guides/installation.md)
- [User Guide](documentation/guides/user_guide.md)
- [Troubleshooting Guide](documentation/guides/troubleshooting.md)
- [Uninstallation Guide](documentation/guides/uninstallation.md)

### Development and Governance

- [Privacy Policy](PRIVACY.md)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)

Development dependencies can be installed using:

    ./venv/bin/python -m pip install -r requirements-dev.txt

## License

The original NetSentry AI source code and documentation
are released under the [MIT License](LICENSE), subject
to applicable third-party licensing requirements.

Copyright (c) 2026 Haseeb Sadiq.

Third-party components retain their respective licenses.
See [Third-Party Notices](THIRD_PARTY_NOTICES.md)
for additional information.

## Disclaimer

NetSentry AI is an educational and experimental network security analysis platform.

It is not a replacement for a professionally managed intrusion detection system, security operations center or comprehensive network security audit.

Users are responsible for ensuring that their network monitoring activities comply with applicable laws and authorization requirements.

---

<div align="center">

**NetSentry AI**

Local Intelligence. Network Visibility. Security Awareness.

</div>
