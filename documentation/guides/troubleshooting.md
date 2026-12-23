# NetSentry AI — Troubleshooting Guide

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Introduction

This guide provides diagnostic procedures and solutions
for common NetSentry AI installation, monitoring,
permission and artificial intelligence issues.

Always investigate the underlying cause before modifying
system security settings.

## 2. Initial System Diagnostics

From the application installation directory, execute:

```bash
bash scripts/check_system.sh
```

The diagnostic script checks:

- Operating system compatibility
- Available memory and storage
- Required system utilities
- Python virtual environment
- Python dependency consistency
- Network capture interface availability
- Optional local AI availability
- Desktop launcher registration

Resolve required dependency failures before continuing.

## 3. Application Does Not Launch

### Possible Causes

- Missing Python virtual environment
- Missing Python dependencies
- Missing system utilities
- Incorrect installation directory
- Another launcher-managed application instance

### Diagnostic Commands

```bash
ls -lh venv/bin/python

./venv/bin/python --version

./venv/bin/python -m pip check

bash scripts/check_system.sh
```

Launch the application from the terminal to inspect
diagnostic messages:

```bash
bash scripts/launch_netsentry.sh
```

Review the launcher log:

```bash
tail -n 50 logs/launcher.log
```

If installation is incomplete, rerun the installer:

```bash
bash scripts/install.sh
```

Use NETSENTRY_PYTHON=python3.14 if an explicit Python
interpreter is required.

Do not run the application or installer as root.

## 4. Python Version Incompatibility

NetSentry AI version 1.0.0-rc1 requires Python 3.14.

Verify the available Python version:

```bash
python3 --version

python3.14 --version
```

If Python 3.14 is installed, specify it explicitly:

```bash
NETSENTRY_PYTHON=python3.14 bash scripts/install.sh
```

An existing virtual environment may need to be recreated
if it was built using an incompatible interpreter.

Close the application and preserve the existing
environment before recreating it.

Do not replace the operating system's default Python.

## 5. Missing Python Dependencies

Check dependency consistency:

```bash
./venv/bin/python -m pip check
```

Verify required imports:

```bash
./venv/bin/python -c \
"import PySide6, pyqtgraph, numpy, reportlab, sqlite3; print('Imports successful')"
```

If dependencies are missing, rerun the installer or
install the pinned requirements:

```bash
./venv/bin/python -m pip install -r requirements.txt
```

Avoid upgrading individual packages without checking
compatibility with the application.

## 6. No Network Interfaces Available

### Diagnostic Commands

```bash
ip -br addr

dumpcap -D
```

Confirm that the intended network interface is active.

The graphical interface currently filters common
wireless and Ethernet interface name prefixes:

- wl
- en
- eth

Interfaces using other naming conventions may not
appear in the graphical interface.

Interface enumeration does not guarantee that
packet capture permissions are configured correctly.

## 7. Packet Capture Permission Denied

### Diagnostic Commands

```bash
groups

getcap "$(command -v dumpcap)"

dumpcap -D
```

On compatible Ubuntu systems, configure authorized
non-root packet capture using:

```bash
sudo dpkg-reconfigure wireshark-common
```

If permitted by the system security policy, add the
authorized account to the Wireshark group:

```bash
sudo usermod -aG wireshark "$USER"
```

Log out and log back in before testing again.

Membership in the Wireshark group grants sensitive
packet capture privileges.

Do not grant these privileges to unauthorized accounts.

## 8. TShark Cannot Read Capture Files

### Symptoms

Packet capture completes successfully, but TShark
reports that it cannot read the generated capture file.

Example:

```text
tshark: You don't have permission to read the file.
```

### Possible Cause

AppArmor may restrict TShark from reading files
outside explicitly authorized directories.

This issue was confirmed during the isolated
NetSentry AI release deployment test.

### Diagnose the Restriction

```bash
sudo journalctl -k --since "10 minutes ago" --no-pager |
grep -i 'apparmor="DENIED"' |
grep -i tshark
```

Look for a denial associated with the actual
NetSentry AI capture file.

### Resolution

Follow the AppArmor compatibility section of the
[Installation Guide](installation.md#11-apparmor-compatibility).

The resolution involves:

1. Confirming the relevant AppArmor denial.
2. Backing up the existing local profile configuration.
3. Adding a narrowly scoped capture directory read rule.
4. Reloading the TShark profile.
5. Repeating packet analysis.

Do not disable AppArmor or grant unrestricted
filesystem access to TShark.

## 9. Monitoring Session Captures Zero Packets

### Possible Causes

- Incorrect network interface
- Inactive network connection
- Minimal network activity
- Capture permission problems
- Very short monitoring duration

### Diagnostic Procedure

List available capture interfaces:

```bash
dumpcap -D
```

Select an active interface that you are authorized
to monitor.

Replace YOUR_INTERFACE with the actual interface name:

```bash
dumpcap -i YOUR_INTERFACE -p -a duration:5 \
-w network_capture/troubleshooting_test.pcapng
```

Inspect the resulting capture:

```bash
tshark -r network_capture/troubleshooting_test.pcapng \
-c 5 -T fields -e frame.number \
-e _ws.col.Protocol -e frame.len
```

If the capture contains packets, repeat the monitoring
session through NetSentry AI.

Empty captures are not sufficient evidence for
a network security assessment.

The troubleshooting capture may contain sensitive data.
Retain or remove it according to your security policy.

## 10. Network Analysis Fails

### Possible Causes

- Missing capture file
- Unsupported capture file format
- Corrupted capture file
- TShark permission restrictions
- TShark execution timeout

Verify the capture directory:

```bash
ls -lh network_capture/
```

Confirm that the intended capture file exists.

Supported capture file extensions are:

- .pcap
- .pcapng

Use TShark to inspect the specific capture file.

Replace CAPTURE_FILE.pcapng with its actual filename:

```bash
tshark -r network_capture/CAPTURE_FILE.pcapng -c 5
```

If TShark reports an error, investigate that error
before attempting another application analysis.

Avoid sharing raw diagnostic packet output publicly.

## 11. AI Assistant Is Unavailable

### Possible Causes

- Ollama is not installed
- Ollama service is not running
- Required language model is missing
- Insufficient available memory
- Local API communication failure

### Diagnostic Commands

```bash
ollama --version

ollama list
```

Inspect the local API endpoint if curl is available:

```bash
curl --max-time 5 http://127.0.0.1:11434/api/tags
```

If Ollama is installed but not running, start it
in a separate terminal:

```bash
OLLAMA_HOST=127.0.0.1:11434 \
OLLAMA_NO_CLOUD=1 \
ollama serve
```

Do not start another server if an appropriate
Ollama service is already running.

Download the required model if it is missing:

```bash
ollama pull qwen2.5:3b
```

Review AI service diagnostics:

```bash
tail -n 50 logs/ai_service.log

tail -n 50 logs/ollama.log
```

Some log files may not exist until the corresponding
service has been used.

Supported deterministic questions remain available
without generative AI inference.

## 12. AI Responses Are Slow

Local language model inference can be computationally
expensive, particularly on older processors.

### Diagnostic Commands

```bash
free -h

ollama ps

top
```

### Recommended Actions

- Allow sufficient time for initial model loading.
- Close unnecessary memory-intensive applications.
- Avoid running multiple large models simultaneously.
- Use supported factual questions where appropriate.
- Keep sufficient available memory and storage.

The application uses optimized prompts for supported
general cybersecurity questions.

Observed response times vary according to hardware,
model loading, prompt size and generated response length.

Slow inference does not necessarily indicate an
application failure.

## 13. AI Responses Are Incorrect

The language model may produce inaccurate explanations
or unsupported conclusions.

NetSentry AI implements selected rule-based response
validation and a factual fallback mechanism.

These mechanisms do not guarantee complete accuracy.

When an answer appears incorrect:

1. Inspect the response source.
2. Compare the answer with the Dashboard.
3. Review the underlying security report.
4. Check the relevant historical records.
5. Ask a more specific factual question.
6. Independently verify important security conclusions.

Never treat an AI-generated security assessment as
definitive proof of an attack or network safety.

## 14. No Security Alerts Are Displayed

A monitoring session with zero alerts may be operating
correctly.

The current detection engine generates findings only
when configured heuristic conditions are met.

Check the detection thresholds in the Settings page.

Remember:

- Zero alerts does not guarantee network security.
- A generated alert does not prove malicious activity.
- Lower thresholds may increase false positives.
- Higher thresholds may increase false negatives.

Use additional evidence when investigating
potential security incidents.

## 15. Security Report Is Missing

A fresh installation may not contain a security report.

The report is normally created after a successful
monitoring session.

Check the report directory:

```bash
ls -lh reports/
```

Verify whether the current report exists:

```bash
test -f reports/security_report.json \
&& echo "Security report available"
```

If the report is missing, complete an authorized
monitoring session.

If a monitoring session fails after database storage,
a historical record may exist without a corresponding
updated JSON report.

Database and report storage are separate operations.

## 16. Database Problems

The historical monitoring database is stored at:

```text
database/netsentry.db
```

Close NetSentry AI before performing database
maintenance or backup operations.

Check whether the database exists:

```bash
ls -lh database/netsentry.db
```

Perform a read-only integrity check:

```bash
./venv/bin/python - <<'PY'
import sqlite3
from pathlib import Path

path = Path("database/netsentry.db").resolve()

if not path.is_file():
    raise SystemExit("Database file not found")

connection = sqlite3.connect(
    path.as_uri() + "?mode=ro",
    uri=True
)

try:
    result = connection.execute(
        "PRAGMA integrity_check"
    ).fetchall()

    print(result)
finally:
    connection.close()
PY
```

Expected result for a healthy database:

```text
[('ok',)]
```

Do not delete a damaged database without first
preserving a backup.

Database recovery may require additional SQLite
diagnostic procedures.

## 17. PDF Report Export Fails

### Possible Causes

- Missing current security report
- Missing ReportLab dependency
- Invalid export destination
- Insufficient storage
- Destination permission restrictions

Verify ReportLab availability:

```bash
./venv/bin/python -c \
"import reportlab; print(reportlab.Version)"
```

Check available storage:

```bash
df -h .
```

Select an export destination owned by your normal
user account.

Ensure that a valid monitoring report exists before
attempting PDF export.

## 18. Application Already Running

The launcher uses a file lock to prevent multiple
launcher-managed application instances.

If the launcher reports that NetSentry AI is already
running, check whether an existing window is open.

Inspect matching processes:

```bash
pgrep -af 'frontend.app|launch_netsentry.sh'
```

Allow active monitoring or AI processing to complete.

Close the existing application normally before
launching another instance.

Do not remove the application lock file while an
instance is running.

The lock protects launcher-managed instances and
does not prevent every possible direct Python launch.

## 19. Qt Desktop Portal Warning

The following warning was observed during deployment:

```text
Failed to register with host portal
```

The warning did not prevent application launch or
normal exit in the tested environment.

If the graphical interface operates normally,
the warning may not require corrective action.

If desktop integration or file dialogs fail,
investigate the desktop environment and portal
configuration separately.

## 20. Desktop Application Icon Is Missing

Verify the desktop launcher:

```bash
ls -lh \
"${XDG_DATA_HOME:-$HOME/.local/share}/applications/netsentry-ai.desktop"
```

If desktop-file-validate is available, execute:

```bash
desktop-file-validate \
"${XDG_DATA_HOME:-$HOME/.local/share}/applications/netsentry-ai.desktop"
```

If the launcher is missing or points to an obsolete
installation directory, rerun the installer from
the correct application directory.

## 21. Insufficient Storage

Network captures accumulate over time.

Inspect available storage:

```bash
df -h .
```

Inspect runtime directory sizes:

```bash
du -sh network_capture reports logs database
```

Archive or remove obsolete runtime data only after
reviewing its importance and applicable retention
requirements.

The current release does not implement automatic
capture retention or storage quotas.

## 22. Troubleshooting Decision Flow

```mermaid
flowchart TD

    A["Application Problem"] --> B["Run System Diagnostics"]
    B --> C{"Required Components Available?"}

    C -->|No| D["Repair Missing Dependencies"]
    C -->|Yes| E{"Application Launches?"}

    E -->|No| F["Inspect Launcher Logs"]
    E -->|Yes| G{"Monitoring Works?"}

    G -->|No| H["Check Interface and Capture Permissions"]
    G -->|Yes| I{"Analysis Works?"}

    H --> J["Check Dumpcap and AppArmor"]
    I -->|No| J
    I -->|Yes| K{"AI Available?"}

    K -->|No| L["Check Ollama and Model Availability"]
    K -->|Yes| M["Verify Reports and Historical Records"]

    D --> N["Repeat Relevant Test"]
    F --> N
    J --> N
    L --> N
    M --> N
```

## 23. Reporting an Issue

When reporting a technical issue, provide:

- NetSentry AI version
- Linux distribution and version
- Python version
- TShark version
- Relevant diagnostic output
- Expected application behavior
- Actual application behavior
- Steps required to reproduce the issue

Remove sensitive information before sharing diagnostics.

Do not publicly upload:

- Private packet captures
- Personal network addresses
- Sensitive DNS observations
- Unredacted security reports
- Monitoring databases
- Credentials or authentication information

## 24. Additional Documentation

- [Installation Guide](installation.md)
- [User Guide](user_guide.md)
- [Uninstallation Guide](uninstallation.md)
- [System Architecture](../architecture/system_architecture.md)
- [Monitoring Pipeline](../architecture/monitoring_pipeline.md)
- [Hybrid AI Architecture](../architecture/ai_architecture.md)

## 25. Troubleshooting Philosophy

NetSentry AI follows a diagnostic-first approach.

Investigate the cause of a technical problem before
changing permissions, replacing dependencies or
modifying system security configurations.

Preserve existing security protections and apply
the minimum necessary corrective action.
