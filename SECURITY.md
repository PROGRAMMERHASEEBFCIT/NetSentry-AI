# NetSentry AI — Security Policy

**Author:** Haseeb Sadiq<br>
**Last Updated:** December 23, 2026

## 1. Security Overview

NetSentry AI is an open-source, local-first network
monitoring and AI-assisted cybersecurity analysis project.

The project emphasizes responsible network monitoring,
least-privilege execution, evidence-based analysis and
transparent security limitations.

## 2. Supported Versions

| Version                      | Release Stage     | Maintenance Status |
| ---------------------------- | ----------------- | ------------------ |
| 1.0.0-rc1                    | Release Candidate | Current            |
| Earlier development versions | Development       | Unsupported        |

Users are encouraged to use the latest available release.

As an independently maintained project, NetSentry AI
does not guarantee a specific security update schedule.

## 3. Reporting a Vulnerability

Responsible vulnerability disclosure is encouraged.

Potential vulnerabilities may include:

- Unauthorized access to monitoring data
- Unsafe packet capture permissions
- Command injection
- Improper input validation
- Sensitive information exposure
- Unsafe file handling
- Dependency vulnerabilities
- Database security issues
- AI prompt injection
- Unsupported AI-generated security conclusions
- Application privilege escalation

Use GitHub private vulnerability reporting if it is
enabled for the repository.

If private reporting is unavailable, request a private
communication channel without publicly disclosing
sensitive vulnerability details.

Do not publish exploitable vulnerability information
before the maintainer has had a reasonable opportunity
to investigate the issue.

## 4. Vulnerability Report Requirements

A useful vulnerability report should include:

- Affected application version
- Operating system and version
- Affected application component
- Description of the vulnerability
- Steps required to reproduce the issue
- Expected behavior
- Actual behavior
- Potential security impact
- Suggested mitigation, if available

Use sanitized examples and authorized test environments.

Do not include private packet captures, credentials,
personal information or sensitive monitoring databases.

## 5. Vulnerability Handling Process

```mermaid
flowchart TD

    A["Private Vulnerability Report"]
    B["Initial Assessment"]
    C{"Issue Confirmed?"}
    D["Investigate Root Cause"]
    E["Develop Security Fix"]
    F["Perform Regression Testing"]
    G["Prepare Updated Release"]
    H["Responsible Disclosure"]
    I["Request Additional Evidence or Close Report"]

    A --> B
    B --> C

    C -->|Yes| D
    C -->|No| I

    D --> E
    E --> F
    F --> G
    G --> H
```

This workflow represents the intended vulnerability
handling process.

Response and resolution times depend on issue severity,
complexity and maintainer availability.

## 6. Security Architecture

NetSentry AI incorporates the following security-conscious
design practices:

| Control                      | Purpose                                        |
| ---------------------------- | ---------------------------------------------- |
| Non-Root Execution           | Reduce unnecessary application privileges      |
| Capture Authorization        | Encourage responsible network monitoring       |
| Restricted File Permissions  | Reduce unauthorized runtime data access        |
| Local AI Endpoint            | Minimize unnecessary external AI communication |
| Input Validation             | Reject selected invalid inputs                 |
| Atomic JSON Replacement      | Reduce incomplete report writes                |
| SQLite Transactions          | Maintain session storage consistency           |
| Application Locking          | Prevent duplicate launcher-managed instances   |
| Response Validation          | Detect selected unsupported AI claims          |
| Factual Fallback             | Reduce reliance on rejected AI responses       |
| Controlled Release Packaging | Reduce accidental runtime data distribution    |

These controls address selected security risks and do not
constitute a comprehensive security guarantee.

## 7. Principle of Least Privilege

NetSentry AI should operate under a normal user account.

Packet capture privileges should be granted only to
authorized users through appropriate operating system
security mechanisms.

The application should not require unrestricted
administrative privileges during normal operation.

Users should:

- Preserve AppArmor protections where applicable.
- Restrict packet capture privileges.
- Avoid publicly readable capture files.
- Avoid running the graphical application as root.
- Review application-specific permission rules.
- Remove obsolete permissions when retiring installations.

## 8. Network Monitoring Security

NetSentry AI captures and analyzes network traffic
for authorized defensive and educational purposes.

Users must obtain appropriate authorization before
monitoring network interfaces.

Captured traffic may contain sensitive information,
including network addresses, domain names and
unencrypted application data.

Unauthorized monitoring is outside the intended
scope of this project.

## 9. Security Detection Limitations

The current detection engine evaluates configurable
heuristic indicators, including:

- High ICMP traffic proportion
- Potential port scanning
- High DNS query frequency
- Unusually long DNS domain names
- High DNS label counts

These indicators identify selected traffic characteristics
that may require investigation.

A generated alert does not independently establish
malicious activity.

Zero alerts does not establish network security.

The current release is not a replacement for:

- Enterprise intrusion detection systems
- Endpoint detection and response platforms
- Security information and event management systems
- Professional penetration testing
- Comprehensive security assessments

## 10. Artificial Intelligence Security

NetSentry AI uses a hybrid intelligence architecture
combining deterministic processing, historical analysis
and optional local language model inference.

The application includes selected rule-based response
validation checks and factual fallback mechanisms.

However, AI-generated responses may contain:

- Incorrect technical explanations
- Unsupported security conclusions
- Incomplete analysis
- Misinterpretation of historical observations
- Unverified recommendations

AI response validation does not guarantee complete
protection against hallucinations or prompt injection.

Important security decisions must be independently
verified against reliable evidence.

The application does not implement autonomous
incident response.

## 11. Dependency Security

NetSentry AI integrates third-party software,
Python libraries and language models.

The project uses pinned Python dependency versions
to improve installation reproducibility.

Pinned dependencies do not guarantee the absence
of known or unknown vulnerabilities.

Users and maintainers should periodically review:

- Python dependency security advisories
- Operating system security updates
- Wireshark and TShark updates
- Ollama security updates
- Language model compatibility
- Third-party licensing requirements

Dependency updates should be followed by appropriate
compatibility and regression testing.

## 12. Secure Release Distribution

Public release archives are intended to contain
application source code, documentation, assets
and installation utilities.

Private runtime information must not be distributed.

Excluded information includes:

- Raw network captures
- Historical monitoring databases
- Generated security reports
- Personal application settings
- Diagnostic logs
- Python virtual environments
- Credentials and private keys

Release archives include SHA-256 checksum files
for integrity verification.

Checksums do not independently establish publisher
authenticity.

Cryptographically signed releases are not currently
implemented.

## 13. Security Testing

The release candidate has undergone selected automated
regression and deployment tests.

| Test Category           |  Passed |
| ----------------------- | ------: |
| Monitoring Pipeline     |   20/20 |
| Security Detection      |   24/24 |
| Edge Case Handling      |   25/25 |
| Factual Intelligence    |   23/23 |
| AI Response Validation  |   16/16 |
| Historical Intelligence |   24/24 |
| Total                   | 132/132 |

Additional deployment validation included:

- Fresh dependency installation
- Database initialization
- Non-root packet capture
- AppArmor compatibility
- Local AI service startup
- Desktop application launch
- Monitoring session storage
- JSON report generation

The reported tests cover selected implemented behaviors.

They do not constitute an independent security audit,
penetration test or comprehensive code coverage assessment.

## 14. Known Security Limitations

The current release does not implement:

- Application-managed encryption at rest
- Automatic sensitive information redaction
- Comprehensive intrusion detection
- Machine learning-based anomaly detection
- Enterprise authentication and authorization
- Role-based access control
- Automatic capture retention enforcement
- Comprehensive prompt injection protection
- Cryptographically signed release archives
- Independent security certification

These limitations should be considered before using
the application in sensitive or production environments.

## 15. Responsible Security Research

Security researchers are encouraged to evaluate
NetSentry AI in authorized environments.

Responsible research should:

- Respect user privacy.
- Avoid unauthorized network monitoring.
- Avoid accessing unrelated personal information.
- Avoid disrupting third-party systems.
- Use synthetic or sanitized test data where possible.
- Report confirmed vulnerabilities responsibly.

## 16. Security Development Roadmap

Potential future security improvements include:

- Automated dependency vulnerability scanning
- Repository secret scanning
- Expanded security regression tests
- Improved AI response validation
- Capture anonymization
- Sensitive information redaction
- Automated retention policies
- Signed release artifacts
- Continuous integration security checks
- Machine learning-based anomaly detection
- External intrusion detection integration

These items represent proposed future enhancements
rather than implemented security capabilities.

## 17. Additional Documentation

- [Privacy Policy](PRIVACY.md)
- [MIT License](LICENSE)
- [Installation Guide](documentation/guides/installation.md)
- [Troubleshooting Guide](documentation/guides/troubleshooting.md)
- [System Architecture](documentation/architecture/system_architecture.md)
- [Hybrid AI Architecture](documentation/architecture/ai_architecture.md)

## 18. Security Disclaimer

NetSentry AI is provided under the MIT License.

The application is intended for authorized network
monitoring, educational research and defensive
cybersecurity analysis.

It does not guarantee detection of all threats,
prevention of security incidents or accuracy of
all AI-generated explanations.

Users remain responsible for appropriate security
controls, independent verification and lawful operation.
