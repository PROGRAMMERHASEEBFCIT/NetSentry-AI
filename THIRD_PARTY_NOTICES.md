# NetSentry AI — Third-Party Notices

**Application Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq<br>
**Last Updated:** December 23, 2026

## 1. Overview

NetSentry AI integrates third-party software, Python
libraries, system utilities and a locally hosted
language model.

The original NetSentry AI source code and documentation
are provided under the MIT License, to the extent that
the project author has the right to license them.

Third-party components remain subject to their
respective copyright and licensing terms.

The NetSentry AI MIT License does not replace or
override third-party licenses.

## 2. Production Python Dependencies

The following inventory is based on installed package
metadata and available license classifiers.

| Component          | Version    | Declared License                              |
| ------------------ | ---------- | --------------------------------------------- |
| Charset Normalizer | 3.5.3      | MIT                                           |
| Colorama           | 0.4.6      | BSD                                           |
| NumPy              | 2.5.5      | BSD-3-Clause and additional licenses          |
| Pillow             | 13.0.0     | MIT-CMU                                       |
| PyQtGraph          | 0.14.0     | MIT                                           |
| PySide6            | 6.12.1     | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| PySide6 Addons     | 6.12.1     | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| PySide6 Essentials | 6.12.1     | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| PySide6 PDF        | 6.12.1.140 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| PySide6 WebEngine  | 6.12.1.140 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| ReportLab          | 5.1.3      | BSD                                           |
| Shiboken6          | 6.12.1     | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |

Package-level license metadata may not describe every
bundled component or applicable licensing obligation.

The authoritative license texts distributed with
each dependency should be consulted.

## 3. Development Dependencies

| Component | Version | Declared License |
| --------- | ------- | ---------------- |
| Scapy     | 2.8.0   | GPL-2.0-only     |

Scapy is used by the synthetic packet generation
utilities within the tests directory.

It is not imported by the core application modules
identified during the dependency review.

Development dependencies are maintained separately
in requirements-dev.txt.

The separation of development dependencies does not
remove their applicable licensing obligations.

## 4. External System Components

NetSentry AI relies on independently installed
system utilities and runtime services.

| Component          | Purpose                         |
| ------------------ | ------------------------------- |
| Python             | Application runtime             |
| Wireshark / TShark | Network packet analysis         |
| Dumpcap            | Network packet capture          |
| SQLite             | Historical monitoring storage   |
| iproute2           | Network interface discovery     |
| Ollama             | Local language model inference  |
| Qwen 2.5 3B        | AI-assisted explanations        |
| AppArmor           | Operating system access control |
| util-linux flock   | Application instance locking    |

These components retain their respective upstream
licenses and distribution conditions.

The specific Qwen 2.5 3B model license must be
reviewed independently before model redistribution.

## 5. Qt and PySide6 Licensing

NetSentry AI uses PySide6 for its graphical
desktop application.

Qt and PySide6 are available under multiple
licensing arrangements.

Applicable LGPL, GPL or commercial licensing
requirements depend on the components used
and the method of distribution.

Distributors must review the relevant Qt modules,
bundled libraries and upstream licensing terms.

This document does not establish that every Qt
component is eligible for LGPL distribution.

## 6. Distribution Architecture

NetSentry AI is designed to be distributed as
a source-based application archive.

The intended release archive does not bundle:

- Python virtual environments
- Third-party Python package binaries
- Wireshark executables
- Ollama executables
- Language model weights
- Operating system libraries

Required dependencies are installed separately
through their respective distribution mechanisms.

Source-based distribution reduces the amount of
third-party binary redistribution but does not
automatically eliminate licensing obligations.

## 7. Copyright and Attribution

All third-party copyright notices, license texts
and applicable attribution requirements must
be respected.

NetSentry AI does not claim ownership of
third-party software, frameworks, utilities
or language models.

Third-party names are used to identify the
technologies integrated into the project.

No endorsement or affiliation with their
respective maintainers is implied.

## 8. Dependency License Review

Maintainers should review third-party licensing
requirements when:

- Adding new dependencies
- Updating dependency versions
- Bundling executable files
- Redistributing language model weights
- Creating standalone binary installers
- Changing the application distribution method

A dependency inventory is not a substitute
for reviewing authoritative license texts.

## 9. Additional Documentation

- [Project License](LICENSE)
- [Privacy Policy](PRIVACY.md)
- [Security Policy](SECURITY.md)
- [Installation Guide](documentation/guides/installation.md)

## 10. Acknowledgements

NetSentry AI is made possible by the work of
open-source developers, researchers and
software maintainers.

The project acknowledges the contributions of
the Python, Qt, Wireshark, SQLite, Ollama,
Qwen and wider open-source communities.
