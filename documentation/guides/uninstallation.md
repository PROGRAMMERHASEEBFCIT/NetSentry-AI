# NetSentry AI — Uninstallation Guide

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Introduction

NetSentry AI provides a safe uninstallation mechanism
that removes desktop integration while preserving
application files and personal monitoring data.

Users can choose whether to retain or manually remove
the remaining application components.

## 2. Before Uninstallation

Before uninstalling NetSentry AI:

- Allow active monitoring sessions to complete.
- Allow active AI processing to finish.
- Close the application normally.
- Export important security reports.
- Back up required historical monitoring records.
- Preserve important packet captures.

Network captures and monitoring records may contain
sensitive information.

## 3. Uninstallation Options

| Option                     | Result                                               |
| -------------------------- | ---------------------------------------------------- |
| Standard Uninstallation    | Removes desktop launcher                             |
| Manual Application Removal | Removes application files and runtime data           |
| AI Model Removal           | Removes the optional local language model            |
| Permission Cleanup         | Removes obsolete application-specific security rules |

Standard uninstallation is the recommended starting point.

## 4. Standard Uninstallation

Open a terminal inside the NetSentry AI installation
directory.

Execute:

```bash
bash scripts/uninstall.sh
```

The uninstallation script:

1. Verifies the desktop launcher location.
2. Checks whether the launcher belongs to this installation.
3. Requests user confirmation.
4. Removes the desktop launcher.
5. Updates the desktop application database if available.

The script does not automatically delete monitoring data,
application files or system dependencies.

Do not execute the uninstallation script using sudo.

## 5. Verify Uninstallation

Check whether the desktop launcher still exists:

```bash
if test -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/netsentry-ai.desktop"; then
    echo "Desktop launcher still exists"
else
    echo "Desktop launcher removed"
fi
```

The application should no longer appear in the desktop
application menu after the menu refreshes.

## 6. Preserved Application Components

Standard uninstallation preserves:

| Component            | Location               |
| -------------------- | ---------------------- |
| Application Source   | Installation directory |
| Python Environment   | venv/                  |
| Network Captures     | network_capture/       |
| Security Reports     | reports/               |
| Historical Database  | database/netsentry.db  |
| Application Settings | config/settings.json   |
| Diagnostic Logs      | logs/                  |
| Local AI Model       | Ollama-managed storage |

This design reduces the risk of accidental data loss.

## 7. Back Up Monitoring Data

Close the application before creating a backup.

From the installation directory, execute:

```bash
umask 077

mkdir -p "$HOME/NetSentry-Backups"

tar -czf \
"$HOME/NetSentry-Backups/NetSentry-Data-$(date +%Y%m%d_%H%M%S).tar.gz" \
network_capture reports database config logs
```

Verify the backup:

```bash
ls -lh "$HOME/NetSentry-Backups/"
```

Inspect the archive contents before deleting the
original application directory.

The backup may contain sensitive network information
and should be stored securely.

## 8. Complete Application Removal

After completing standard uninstallation and verifying
your backup, locate the NetSentry AI installation
directory using your file manager.

Confirm that the directory belongs to the intended
NetSentry AI installation.

Move the directory to the Trash or remove it according
to your organization's data retention policy.

Removing the installation directory also removes its
Python environment, configuration and local runtime data.

Permanent deletion may not be reversible.

The standard uninstallation script intentionally
does not perform this operation automatically.

## 9. Optional AI Model Removal

The Qwen 2.5 3B language model is managed by Ollama
rather than NetSentry AI.

List installed models:

```bash
ollama list
```

If the model is no longer required by any application,
remove it using:

```bash
ollama rm qwen2.5:3b
```

This operation is optional.

Other applications may depend on the same model.

Removing the model does not uninstall Ollama itself.

## 10. Optional AI Service Cleanup

The Ollama service may continue running after
NetSentry AI closes.

Inspect active models:

```bash
ollama ps
```

If the model is not being used by another application,
it can be unloaded from memory:

```bash
ollama stop qwen2.5:3b
```

This unloads the model without deleting its stored files.

Do not terminate shared AI services without confirming
that other applications are not using them.

## 11. AppArmor Permission Cleanup

If an application-specific AppArmor permission rule
was added during installation, remove it when permanently
retiring that installation.

Inspect the existing local configuration:

```bash
sudo cat /etc/apparmor.d/local/tshark
```

Back up the configuration before editing:

```bash
sudo cp /etc/apparmor.d/local/tshark \
"/etc/apparmor.d/local/tshark.backup-$(date +%Y%m%d_%H%M%S)"
```

Open the local configuration:

```bash
sudoedit /etc/apparmor.d/local/tshark
```

Remove only the exact permission rule associated with
the retired NetSentry AI installation.

Preserve rules belonging to other applications and
active NetSentry AI installations.

Reload the AppArmor profile:

```bash
sudo apparmor_parser -r /etc/apparmor.d/tshark
```

If profile reloading fails, investigate the error
and restore the backed-up configuration if necessary.

Do not disable AppArmor.

## 12. Optional Capture Permission Cleanup

If Wireshark group membership was granted exclusively
for NetSentry AI and is no longer required, an authorized
administrator may remove that membership:

```bash
sudo gpasswd -d "$USER" wireshark
```

Log out and log back in to activate the change.

Do not remove group membership if other authorized
network analysis tools require it.

## 13. System Dependencies

NetSentry AI does not automatically uninstall shared
system dependencies.

These may include:

- Python
- TShark
- Dumpcap
- Wireshark
- Ollama
- Networking utilities
- Desktop integration utilities

Other applications may depend on these components.

Review dependency requirements before removing any
system package.

## 14. Reinstallation

If the original application directory has been preserved,
desktop integration can be restored by executing:

```bash
bash scripts/install.sh
```

If Python 3.14 must be selected explicitly:

```bash
NETSENTRY_PYTHON=python3.14 bash scripts/install.sh
```

If the application directory was removed, obtain and
extract the official release archive again.

Restore required monitoring data from a verified backup
while the application is closed.

## 15. Uninstallation Validation

The standard uninstallation workflow was tested during
release candidate preparation.

| Verification                  | Result |
| ----------------------------- | ------ |
| User Confirmation             | Passed |
| Cancellation Behavior         | Passed |
| Desktop Launcher Removal      | Passed |
| Launcher Removal Verification | Passed |
| Application Reinstallation    | Passed |

Complete runtime data preservation has not been
independently verified using file integrity comparisons.

## 16. Additional Documentation

- [Installation Guide](installation.md)
- [User Guide](user_guide.md)
- [Troubleshooting Guide](troubleshooting.md)

## 17. Uninstallation Philosophy

NetSentry AI prioritizes user control, data preservation
and minimal changes to the operating system.

Uninstallation should not unnecessarily remove shared
dependencies, personal monitoring records or existing
system security protections.
