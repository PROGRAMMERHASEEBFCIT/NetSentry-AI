# NetSentry AI — Installation Guide

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Introduction

This guide explains how to install, configure and launch
NetSentry AI on a Linux desktop system.

NetSentry AI provides local network monitoring, automated
security analysis, historical analytics and AI-assisted
cybersecurity intelligence.

The application is designed to operate without a paid
cloud AI API.

## 2. System Requirements

### Tested Environment

| Component         | Tested Configuration |
| ----------------- | -------------------- |
| Operating System  | Ubuntu 26.04.1 LTS   |
| Architecture      | x86-64               |
| Processor         | Intel Core i7-6700   |
| CPU Configuration | 4 cores, 8 threads   |
| Memory            | 16 GB RAM            |
| Python            | 3.14.4               |
| TShark            | 4.6.4                |
| AI Model          | Qwen 2.5 3B          |
| AI Inference      | CPU-based            |

### Recommended Configuration

- Linux desktop operating system
- Quad-core processor or better
- 16 GB RAM
- At least 5 GB available storage for initial setup
- Additional storage for network captures
- Internet connection for initial dependency installation

These recommendations are based on the tested environment.
Minimum hardware requirements have not been independently
established.

A dedicated GPU is not required in the tested configuration.

## 3. Required Software

| Software           | Purpose                           | Requirement |
| ------------------ | --------------------------------- | ----------- |
| Python 3.14        | Application runtime               | Required    |
| Python venv        | Isolated Python environment       | Required    |
| TShark             | Network traffic analysis          | Required    |
| Dumpcap            | Packet capture                    | Required    |
| ip                 | Network interface discovery       | Required    |
| flock              | Application locking               | Required    |
| Ollama             | Local AI inference                | Optional    |
| Qwen 2.5 3B        | Generative AI model               | Optional    |
| desktop-file-utils | Desktop integration validation    | Recommended |
| Zenity             | Graphical launcher error messages | Optional    |

Core network monitoring and supported deterministic
intelligence can operate without generative AI.

## 4. Install System Dependencies

On a compatible Ubuntu system, install the required
networking and desktop utilities:

```bash
sudo apt update

sudo apt install tshark wireshark-common \
iproute2 util-linux desktop-file-utils zenity
```

Install Python 3.14 and its virtual environment support
if available from your distribution repositories:

```bash
sudo apt install python3.14 python3.14-venv
```

Package availability varies between Linux distributions.

Do not replace your operating system's default Python
installation to satisfy this requirement.

## 5. Verify System Dependencies

```bash
python3.14 --version

tshark --version

dumpcap --version

ip -br addr

command -v flock
```

Confirm that Python 3.14 and the required networking
utilities are available before continuing.

## 6. Configure Non-Root Packet Capture

NetSentry AI should not be launched as root.

On Ubuntu systems using Debian-style Wireshark packaging,
configure authorized non-root packet capture:

```bash
sudo dpkg-reconfigure wireshark-common
```

When prompted whether non-superusers should be allowed
to capture packets, select Yes only if appropriate for
your system's security policy.

Add your authorized user account to the Wireshark group:

```bash
sudo usermod -aG wireshark "$USER"
```

Log out and log back in to activate group membership.

Verify the configuration:

```bash
groups

getcap "$(command -v dumpcap)"

dumpcap -D
```

The interface list should contain the available network
capture interfaces.

Interface enumeration alone does not establish that
packet capture permissions are working correctly.

Membership in the Wireshark group grants sensitive packet
capture privileges. Only authorized accounts should
receive this access.

## 7. Obtain NetSentry AI

Download the official release archive and its accompanying
SHA-256 checksum file.

Keep both files in the same directory.

Verify archive integrity:

```bash
sha256sum -c NetSentry-AI-1.0.0-rc1.tar.gz.sha256
```

Expected result:

```text
NetSentry-AI-1.0.0-rc1.tar.gz: OK
```

A matching checksum verifies archive integrity against
the supplied checksum. It does not independently
authenticate the publisher.

Extract the application:

```bash
mkdir -p ~/Applications

tar -xzf NetSentry-AI-1.0.0-rc1.tar.gz \
-C ~/Applications
```

Enter the application directory:

```bash
cd ~/Applications/NetSentry-AI-1.0.0-rc1
```

## 8. Configure Local Artificial Intelligence

This section is optional for core network monitoring.

Install Ollama using its official installation instructions:

https://ollama.com/download/linux

Verify the installation:

```bash
ollama --version
```

If the Ollama service is not already running, start it
in a separate terminal:

```bash
OLLAMA_HOST=127.0.0.1:11434 \
OLLAMA_NO_CLOUD=1 \
ollama serve
```

With the service running, download the required model:

```bash
ollama pull qwen2.5:3b
```

Verify model availability:

```bash
ollama list
```

The required model should appear in the installed model list.

The model requires approximately 1.9 GB of storage.

NetSentry AI includes an automated service manager that
can start Ollama when the application launches.

The application does not automatically download missing
language models.

The privacy configuration of an independently running
Ollama service must be verified separately.

## 9. Install NetSentry AI

From the application directory, execute:

```bash
NETSENTRY_PYTHON=python3.14 bash scripts/install.sh
```

The installer performs the following operations:

1. Validates the operating system and user account.
2. Checks required system utilities.
3. Creates an isolated Python virtual environment.
4. Installs pinned Python dependencies.
5. Verifies dependency consistency.
6. Initializes runtime directories.
7. Initializes the SQLite database.
8. Creates the default application configuration.
9. Registers the Linux desktop launcher.
10. Executes system compatibility checks.

Do not execute the installer using sudo.

Initial dependency installation requires internet access.

## 10. Runtime Directory Structure

After installation, the application initializes the
following local runtime components:

```text
NetSentry-AI-1.0.0-rc1/
|
|-- venv/
|-- network_capture/
|-- reports/
|-- logs/
|-- config/
|   |-- settings.json
|-- database/
    |-- netsentry.db
```

These directories may contain private monitoring data.

Do not upload them to public repositories.

## 11. AppArmor Compatibility

Some Linux systems restrict TShark file access through
AppArmor profiles.

A successful packet capture may still be followed by
a TShark permission error.

This behavior was encountered during the isolated
release deployment test.

### Diagnose the Restriction

If TShark cannot read a capture file, inspect recent
kernel audit messages:

```bash
sudo journalctl -k --since "10 minutes ago" --no-pager |
grep -i 'apparmor="DENIED"' |
grep -i tshark
```

Confirm that the denied path corresponds to the
NetSentry AI capture directory.

Do not modify AppArmor if no relevant denial exists.

### Apply a Narrow Permission Rule

The following procedure applies to systems with an
existing TShark AppArmor profile that includes
/etc/apparmor.d/local/tshark.

Confirm the profile and local configuration exist:

```bash
ls -l /etc/apparmor.d/tshark

ls -l /etc/apparmor.d/local/tshark
```

If either file is missing, consult your distribution's
AppArmor configuration documentation before continuing.

Enter the actual NetSentry AI installation directory.

Back up the existing local configuration:

```bash
sudo cp /etc/apparmor.d/local/tshark \
"/etc/apparmor.d/local/tshark.backup-$(date +%Y%m%d_%H%M%S)"
```

For the standard installation path used in this guide,
define the narrowly scoped read permission:

```bash
RULE="owner $HOME/Applications/NetSentry-AI-1.0.0-rc1/network_capture/*.pcapng r,"
```

If NetSentry AI is installed elsewhere, replace the path
with the actual absolute installation path.

Add the permission only if it does not already exist:

```bash
if ! sudo grep -Fxq "$RULE" /etc/apparmor.d/local/tshark; then
    printf '\n%s\n' "$RULE" |
    sudo tee -a /etc/apparmor.d/local/tshark
fi
```

Reload the profile:

```bash
sudo apparmor_parser -r /etc/apparmor.d/tshark
```

If reloading fails, stop and investigate the error.
Restore the backed-up configuration if necessary.

This rule permits read access to user-owned PCAPNG files
inside the specified capture directory.

It does not grant unrestricted home directory access.

### Security Requirements

- Do not disable AppArmor.
- Do not make capture files publicly readable.
- Do not run NetSentry AI as root.
- Do not grant unrestricted filesystem access to TShark.
- Preserve existing security policies.
- Remove obsolete application-specific permission rules
  when retiring an installation.

The installer does not automatically modify AppArmor.

## 12. Verify Application Installation

Run the system compatibility checker:

```bash
bash scripts/check_system.sh
```

The checker examines:

- Operating system compatibility
- Processor and memory information
- Available disk space
- Required system utilities
- Python environment
- Python dependency consistency
- Capture interface availability
- Optional AI service availability
- Desktop launcher registration

Resolve required dependency failures before continuing.

An optional AI availability warning does not necessarily
prevent core network monitoring.

## 13. Launch NetSentry AI

### Desktop Application Menu

Search for NetSentry AI in your Linux application menu.

Select the application icon to launch the program.

### Terminal Launch

Alternatively, execute:

```bash
bash scripts/launch_netsentry.sh
```

The launcher checks required components, manages the
optional local AI service and starts the graphical
application.

It also prevents duplicate launcher-managed application
instances.

## 14. First Monitoring Session

1. Open NetSentry AI.
2. Select an authorized network interface.
3. Set the capture duration to 10 seconds.
4. Start monitoring.
5. Confirm that monitoring is authorized.
6. Wait for packet analysis to complete.
7. Review the dashboard and security findings.
8. Open the History page.
9. Verify that the monitoring session has been stored.
10. Open the Reports page and inspect the report.

A successful session should produce:

- A uniquely named PCAPNG capture file
- Network traffic statistics
- Security detection results
- A stored SQLite monitoring session
- A structured JSON security report

## 15. Verify Local AI Intelligence

Open the AI Assistant page.

Try the following questions:

- What is a firewall?
- How many packets were captured?
- What is the dominant network protocol?
- Were any security alerts detected?

Supported factual questions can be answered directly
without language model inference.

General cybersecurity explanations may require the
local language model.

## 16. Installation Storage Requirements

Observed storage measurements from the isolated
deployment environment:

| Component                             | Approximate Size |
| ------------------------------------- | ---------------: |
| Python Virtual Environment            |          822 MiB |
| Installed Application Before Captures |          823 MiB |
| Local AI Model                        |           1.9 GB |

Additional storage is required for downloaded packages,
network captures, historical records, logs and reports.

Capture storage grows with network activity and monitoring
duration.

## 17. Installation Validation

The release candidate was successfully installed into
an isolated directory on December 23, 2026.

| Verification                  | Result                            |
| ----------------------------- | --------------------------------- |
| Archive Integrity             | Passed                            |
| Fresh Dependency Installation | Passed                            |
| Database Initialization       | Passed                            |
| Desktop Integration           | Passed                            |
| Automatic AI Startup          | Passed                            |
| Non-Root Packet Capture       | Passed                            |
| AppArmor Compatibility        | Passed After Manual Configuration |
| Network Analysis              | Passed                            |
| Security Detection            | Passed                            |
| Historical Storage            | Passed                            |
| JSON Report Generation        | Passed                            |

The final deployment monitoring session processed
2,146 packets and 1,666,160 bytes of captured traffic.

This validation was performed on the development computer.
Cross-machine and cross-distribution compatibility
remain unverified.

## 18. Additional Documentation

- [User Guide](user_guide.md)
- [Troubleshooting Guide](troubleshooting.md)
- [Uninstallation Guide](uninstallation.md)
- [System Architecture](../architecture/system_architecture.md)
- [Monitoring Pipeline](../architecture/monitoring_pipeline.md)
- [Hybrid AI Architecture](../architecture/ai_architecture.md)

## 19. Responsible Usage

NetSentry AI must only be used for authorized network
monitoring, educational research and defensive security
analysis.

Network captures and generated reports may contain
sensitive information.

Users are responsible for protecting collected data
and complying with applicable laws and security policies.
