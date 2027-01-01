# Day 14 - Graphical IDS Investigation Workspace

Date: January 1, 2027
Project: NetSentry AI V2.0
Development branch: develop/v2.0

## 1. Objective

Transform the existing Suricata execution, ingestion and
persistence infrastructure into an interactive graphical
security investigation workspace.

## 2. Implemented Components

### IDS Background Worker

File: frontend/workers/ids_worker.py

- QThread-based background execution.
- Offline Suricata capture analysis.
- Structured evidence persistence.
- Unique evidence identifiers.
- Progress and completion signals.
- Controlled error reporting.
- Duplicate evidence handling.

### IDS Investigation Page

File: frontend/pages/ids_investigation.py

- PCAP and PCAPNG file selection.
- Suricata environment readiness indicator.
- Background analysis controls.
- Persistent execution history.
- Execution-specific security intelligence.
- Historical execution metadata.
- Integrated alert investigation controls.

### Severity Intelligence Dashboard

File: frontend/widgets/ids_severity_panel.py

Seven statistical indicators:

- Total alerts.
- Critical.
- High.
- Medium.
- Low.
- Informational.
- Unclassified.

Statistics are scoped to the selected execution or all
historical executions, independently of alert table filters.

### Interactive Alert Table

File: frontend/widgets/ids_alert_table.py

- Nine investigation columns.
- Severity-based visual indicators.
- Read-only security records.
- Single-alert selection.
- Maximum of 1000 displayed records.
- Duplicate identifier rejection.
- Escaped tooltip content.

### Investigation Filters

File: frontend/widgets/ids_filters.py

- Severity filtering.
- Source or destination IP filtering.
- IPv4 and IPv6 normalization.
- Configurable result limits.
- Combined filtering.
- Invalid input rejection.
- Filter reset functionality.

### Alert Evidence Inspector

File: frontend/widgets/ids_alert_inspector.py

- Detection signature and identifiers.
- Network endpoint metadata.
- Protocol information.
- Original and normalized severity.
- Evidence identifiers and fingerprints.
- Evidence line references.
- Read-only investigation details.
- Stale selection clearing.

## 3. Main Application Integration

The IDS Investigation workspace is the tenth application page.

Operation coordination prevents IDS execution from conflicting
with fixed capture, continuous monitoring and AI processing.

Application shutdown is guarded during active IDS processing.

The original stable main branch is preserved.

## 4. Architecture

PCAP or PCAPNG
    -> Background IDS Worker
    -> Suricata Engine
    -> EVE JSON Evidence
    -> Bounded Evidence Reader
    -> Alert Normalization
    -> Alert Deduplication
    -> Transactional SQLite Persistence
    -> Historical Investigation Workspace
    -> Severity Dashboard
    -> Filtered Alert Table
    -> Detailed Evidence Inspector

## 5. Controlled Integration Verification

A synthetic ten-packet capture was analyzed using a controlled
Suricata detection rule.

Verified results:

- Five expected detection alerts.
- One isolated persistent execution.
- Five graphical alert records.
- Execution-specific investigation.
- Severity and endpoint filtering.
- Combined query filtering.
- Evidence traceability.
- Inspector selection and clearing.
- Successful temporary database cleanup.
- No foreign key violations.
- No contamination of the actual IDS database.

Twenty end-to-end integration checks passed.

## 6. Defensive Improvements

- Preserve execution selection when refreshing history.
- Escape untrusted alert tooltip content.
- Validate alert identifiers.
- Bound displayed alert records.
- Reject inconsistent severity statistics.
- Preserve valid filters after invalid input.
- Clear stale evidence inspection state.

## 7. Automated Regression Results

New permanent test modules:

- tests/ids_worker_tester.py
- tests/ids_gui_tester.py

New automated tests:

- IDS worker: 20.
- IDS GUI: 28.
- Total new tests: 48.

Full V2 regression:

- Test modules: 53.
- Tests executed: 993.
- Failures: 0.
- Errors: 0.
- Skipped: 0.
- Resource warnings: 0.
- Execution time: 66.113 seconds.

Original MVP regression: 132 tests, developer-confirmed passed.

Combined automated test inventory: 1125.

Existing page-count regression expectations were updated
from nine to ten following the intentional architecture change.

## 8. Security and Privacy

- Offline IDS execution.
- No automatic firewall modification.
- No automatic Suricata service activation.
- No privileged application execution required.
- Private runtime evidence excluded from Git.
- Parameterized database queries.
- Transactional alert persistence.
- Read-only graphical evidence presentation.

## 9. Known Limitations

- IDS rule matches do not establish confirmed compromise.
- Controlled synthetic detection does not establish real-world
  detection accuracy.
- IDS analysis does not currently support cancellation.
- Engine readiness probing is synchronous.
- Runtime evidence requires future retention management.
- Alert table results are bounded.
- Some GUI tests depend on local environment availability.
- History refresh selection preservation needs a dedicated
  populated-history regression test.
- Full concurrent worker lifecycle testing remains outstanding.
- Evidence references do not independently establish forensic
  authenticity.
- Final visual refinement is scheduled for Days 26 and 27.

## 10. Roadmap Position

Days 11-14: Suricata IDS integration milestone.

Next milestone: Days 15-18, machine learning-based network
anomaly detection.

Planned roadmap completion after Day 14: 46.67 percent.
