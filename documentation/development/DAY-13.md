# Day 13 - Persistent IDS Intelligence

Date: December 31, 2026

Branch: develop/v2.0

## Objective

Build a reliable persistence infrastructure for normalized
Suricata IDS intelligence, including evidence identification,
transactional storage, historical retrieval and failure recovery.

## 1. Database Schema Version 5

Introduced two dedicated tables:

- ids_executions
- ids_alerts

Implemented seven explicit indexes for efficient historical
investigation and alert retrieval.

IDS records remain separate from heuristic live security alerts.

Both IDS tables use SQLite STRICT mode.

## 2. Database Migration Safety

Created a private database backup before migration.

Backup size: 368640 bytes.

Verified fresh database initialization and migration idempotency.

Successfully upgraded an isolated copy of the existing V4
database to V5.

Verified historical record counts and contents across nine
existing application tables.

Preserved:

- 19 monitoring runs
- 1478 traffic metrics
- 93 network connections
- 55 network endpoints
- 32 topology windows
- 5 live security alerts
- 4 monitoring sessions
- 24 protocol statistics
- 1 historical security alert

The actual application database was successfully upgraded
after isolated migration verification.

## 3. IDS Execution Repository

Implemented structured execution metadata and validation.

Capabilities:

- Persistent execution identifiers
- SHA-256 evidence fingerprints
- Engine and version identification
- UTC execution timestamps
- Evidence size accounting
- Event and alert accounting
- Historical execution retrieval
- Duplicate evidence rejection
- Evidence identity conflict protection

## 4. Persistent IDS Alert Repository

Implemented normalized alert persistence with:

- Signature identifiers and revisions
- Security severity
- Source and destination endpoints
- Transport and application protocols
- Unsigned flow identifiers
- Packet references
- Evidence line references
- Alert fingerprints
- Execution relationships

Historical investigation supports:

- Individual alert retrieval
- Execution filtering
- Severity filtering
- Endpoint filtering
- Combined investigation filters
- Severity statistics
- Bounded historical queries

## 5. Protected Evidence Snapshotting

Implemented private temporary evidence snapshots.

Protections include:

- Regular file validation
- Nonblocking source opening
- Bounded chunk reading
- Maximum evidence size enforcement
- Private temporary directories
- Read-only snapshot permissions
- SHA-256 fingerprint calculation
- Source modification detection
- Automatic temporary snapshot cleanup

The evidence fingerprint identifies the imported bytes.
It does not establish forensic authenticity.

## 6. Transactional Persistence Pipeline

Implemented an automated workflow connecting:

1. Completed EVE JSON evidence
2. Protected evidence snapshot
3. Evidence fingerprint calculation
4. Bounded EVE ingestion
5. Alert normalization
6. Alert deduplication
7. Execution metadata insertion
8. Alert insertion
9. Persistent accounting verification
10. Transaction commit or rollback

Evidence parsing occurs before acquiring the database
write lock.

Execution metadata and alerts are committed atomically.

## 7. Real Suricata Integration

Engine version: 8.0.3.

Controlled offline evidence:

- Evidence size: 14078 bytes
- Total events: 12
- Persisted alerts: 5
- Rejected alerts: 0
- Duplicate alerts: 0

All five controlled detections were successfully persisted.

Identical evidence imports and conflicting evidence
identifiers were correctly rejected.

The experiment used an isolated database and synthetic
network traffic.

## 8. Transactional Failure Recovery

Simulated failure during the third alert insertion.

Verified:

- Execution metadata rollback
- Partial alert rollback
- Zero residual execution records
- Zero residual alert records
- Successful retry after failure
- Preserved database integrity

Also verified incomplete ingestion rejection when the
configured event limit was exceeded.

No database transaction was opened for incomplete ingestion.

## 9. Persistent Deduplication

Executed independent Python processes against the same
isolated database.

The first process persisted five alerts.

The second process correctly rejected identical evidence.

Final database contents:

- One execution
- Five alerts

Persistent duplicate protection survives sequential
application restarts.

## 10. Automated Regression Testing

New permanent test modules:

| Module | Tests |
|---|---:|
| IDS migration | 10 |
| Evidence snapshot | 15 |
| IDS execution repository | 22 |
| IDS alert repository | 24 |
| IDS persistence pipeline | 18 |
| Total new tests | 89 |

Updated existing migration integration tests while
preserving historical migration coverage.

### Complete V2 Regression

- Modules: 51
- Tests executed: 945
- Passed: 945
- Failures: 0
- Errors: 0
- Skipped: 0
- Resource warnings: 0
- Execution time: 63.183 seconds

### Original MVP Regression

| Component | Passed |
|---|---:|
| Network analysis | 20 |
| Security detection | 24 |
| Edge cases | 25 |
| AI intelligence | 23 |
| AI response validation | 16 |
| Historical intelligence | 24 |
| Total | 132 |

Combined verified regression inventory: 1077.

## 11. Database and Environment Health

- Schema version: 5
- Database integrity: ok
- Foreign key violations: 0
- Active monitoring runs: 0
- Monitoring accounting mismatches: 0
- IDS accounting mismatches: 0
- Orphan live alerts: 0
- Actual database IDS executions: 0
- Actual database IDS alerts: 0
- Python dependency conflicts: none
- Suricata service: masked and inactive
- Residual capture processes: none

The actual IDS tables remain empty because persistence
experiments used isolated temporary databases.

## 12. Engineering Limitations

- Controlled detections do not establish real-world accuracy.
- Evidence snapshots are not tamper-proof forensic storage.
- SHA-256 fingerprints do not authenticate evidence origin.
- Concurrent competing imports require further testing.
- Sudden power-loss recovery remains untested.
- Cumulative evidence storage limits require implementation.
- Peak ingestion memory consumption requires benchmarking.
- Normalized alerts do not preserve every raw EVE field.
- Malformed and rejected records are counted.
- Raw EVE evidence is not embedded in the database.
- IDS graphical investigation is scheduled for Day 14.

## 13. Next Development Milestone

Day 14 will introduce the graphical IDS investigation
workspace, connecting the persistence infrastructure to
the NetSentry AI desktop application.

Planned capabilities:

- IDS execution history
- Security severity summary
- Historical alert table
- Investigation filters
- Detailed alert inspection
- Evidence references
- Protected background IDS processing
- Responsive graphical integration

## 14. Roadmap Progress

Completed implementation through Day 13 of 30.

Roadmap completion: 43.33 percent.

Allocated development time: 52 of 120 planned hours.
This represents scheduled time, not measured working time.

Day 13 implementation and regression verification completed.
