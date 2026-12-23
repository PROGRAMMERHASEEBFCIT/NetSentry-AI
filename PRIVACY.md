# NetSentry AI — Privacy Policy

**Application Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq<br>
**Last Updated:** December 23, 2026

## 1. Privacy Overview

NetSentry AI is designed as a local-first network monitoring
and cybersecurity analysis application.

The application prioritizes local data processing,
user-controlled storage and transparent intelligence
processing.

Core network analysis does not require an external
cloud service.

## 2. Information Collected

During an authorized monitoring session, NetSentry AI
may collect and process:

- Network packet contents and metadata
- Source and destination IP addresses
- Network protocol information
- Packet lengths and traffic volumes
- DNS queries and domain names
- TCP and UDP port information
- Monitoring timestamps
- Security detection findings
- Network interface information
- Application configuration
- Diagnostic information

Captured packets may contain sensitive information,
including unencrypted communications.

The application does not intentionally decrypt
encrypted application payloads.

## 3. Purpose of Data Processing

Collected network information is processed to provide:

- Network traffic analysis
- Protocol distribution statistics
- DNS and port analysis
- Security threshold evaluation
- Historical monitoring comparisons
- AI-assisted cybersecurity explanations
- Security report generation
- Application diagnostics

Network observations should only be collected for
authorized educational, analytical or defensive
security purposes.

## 4. Local Data Storage

NetSentry AI stores runtime information within its
installation directory.

| Location              | Stored Information                     |
| --------------------- | -------------------------------------- |
| network_capture/      | Raw network packet captures            |
| reports/              | Generated security reports             |
| database/netsentry.db | Historical monitoring records          |
| config/settings.json  | Application configuration              |
| logs/                 | Application and AI service diagnostics |

The optional language model is stored separately
in Ollama-managed storage.

Users are responsible for protecting these files
against unauthorized access.

## 5. Artificial Intelligence and Privacy

NetSentry AI combines deterministic factual processing
with an optional locally hosted language model.

The application uses:

- Deterministic factual intelligence
- Historical factual intelligence
- Ollama local inference
- Qwen 2.5 3B
- Rule-based response validation

The AI client communicates with the following
local loopback endpoint:

```text
http://127.0.0.1:11434
```

Supported factual questions are answered without
language model inference.

For generative questions, selected structured
network statistics and historical observations
may be included in the model prompt.

Raw packet capture files are not directly submitted
as language model prompts.

User-entered questions may also contain sensitive
information and should be written responsibly.

## 6. External Network Communication

NetSentry AI does not require a paid external
AI API for its implemented intelligence features.

Internet access may be required for:

- Initial application downloads
- Python dependency installation
- System dependency installation
- Ollama installation
- Language model downloads
- Software updates

These operations may involve third-party software
repositories and distribution services.

When NetSentry AI starts its own Ollama service,
it requests local loopback binding and disables
cloud functionality through the service environment.

An independently running Ollama service may have
different configuration settings.

Users should verify the privacy and network
configuration of independently managed services.

## 7. Data Processing Architecture

```mermaid
flowchart TD

    A["Authorized Network Interface"]
    B["Local Packet Capture"]
    C["Local Network Analysis"]
    D["Local Security Detection"]
    E["Local SQLite Database"]
    F["Local JSON Report"]
    G["Structured Intelligence Context"]
    H["Local Ollama Service"]
    I["AI Assistant Response"]
    J["User-Controlled Report Export"]

    A --> B
    B --> C
    C --> D

    C --> E
    D --> E

    C --> F
    D --> F

    E --> G
    F --> G

    G --> H
    H --> I

    F --> J
```

This diagram represents the intended local processing
architecture rather than a comprehensive network
communication audit.

## 8. Data Retention

NetSentry AI does not currently implement automatic
capture retention policies.

Network captures and historical monitoring records
may remain on the system until manually removed.

Users should establish appropriate retention periods
based on their requirements and applicable policies.

Before deleting historical records or capture files,
users should preserve any information required for
authorized investigations or documentation.

## 9. Data Sharing and Report Exports

NetSentry AI allows users to export security reports
in JSON and PDF formats.

Exported reports may contain:

- Network addresses
- DNS observations
- Traffic statistics
- Security findings
- Monitoring timestamps

Users should review and redact sensitive information
before sharing reports with other individuals or
publishing them online.

The application does not automatically publish
monitoring reports to GitHub or social media.

## 10. Public Repository Privacy

The public source repository is intended to contain
application source code, documentation, assets and
installation utilities.

Private runtime information must not be included
in public releases.

Excluded runtime information includes:

- Raw packet captures
- Historical monitoring databases
- Generated security reports
- Personal configuration files
- Application logs
- Python virtual environments
- Credentials and private keys

The project uses Git ignore rules and a controlled
release archive builder to reduce accidental
distribution of runtime information.

These mechanisms do not replace manual privacy
and secret-scanning reviews before publication.

## 11. Security Controls

NetSentry AI incorporates several security-conscious
design practices:

- Normal-user application execution
- Authorized packet capture confirmation
- Restricted runtime file permissions
- Local AI communication
- Configurable detection thresholds
- Atomic JSON report replacement
- SQLite transaction-based session storage
- Application instance locking
- Rule-based AI response validation
- Factual fallback mechanisms

These controls reduce selected risks but do not
guarantee complete application or data security.

## 12. User Responsibilities

Users are responsible for:

- Obtaining authorization before monitoring traffic.
- Protecting captured network information.
- Maintaining appropriate filesystem permissions.
- Reviewing exported reports before sharing.
- Managing data retention and backups.
- Maintaining operating system security protections.
- Verifying important AI-generated conclusions.
- Complying with applicable privacy and security laws.

Network monitoring may involve information relating
to other individuals.

Users must respect applicable consent requirements
and organizational policies.

## 13. Privacy Limitations

The current release does not implement:

- Automatic capture anonymization
- Automatic sensitive information redaction
- Application-managed encryption at rest
- Automated data retention enforcement
- Enterprise role-based access control
- Comprehensive privacy compliance auditing
- Independent third-party security certification

Users should consider these limitations when
processing sensitive network information.

## 14. Data Removal

Users retain control over locally stored monitoring
information.

Application removal and data cleanup procedures
are documented in the:

[Uninstallation Guide](documentation/guides/uninstallation.md)

Standard uninstallation preserves runtime data
to reduce accidental data loss.

Complete data removal requires additional
user-controlled actions.

## 15. Third-Party Components

NetSentry AI integrates third-party software and
language models.

These components retain their respective licenses,
privacy practices and security considerations.

Users should review the documentation and privacy
practices of independently installed components.

## 16. Policy Updates

This privacy policy may be updated as the application
architecture, features and data processing mechanisms
evolve.

Future capabilities involving external services,
cloud processing or additional data collection
should be documented before their introduction.

## 17. Privacy Statement

NetSentry AI follows a local-first privacy philosophy.

Its objective is to provide useful network intelligence
while maintaining user control over captured information
and minimizing unnecessary external data processing.

Local processing does not eliminate all privacy risks.

Responsible operation and appropriate data protection
remain essential.
