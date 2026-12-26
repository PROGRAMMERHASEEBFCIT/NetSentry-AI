# Day 04 — Automated Live Monitoring and Persistence

## Development Information

- Date: December 26, 2026
- Version: 2.0.0-dev
- Branch: develop/v2.0
- Development day: 4 of 30
- Focus: Automated continuous traffic processing

## Objectives

- Reliable completed-file notifications
- Adaptive measurement windows
- Background traffic processing
- Automatic database persistence
- Unified live monitoring orchestration
- Graceful monitoring shutdown
- Regression testing

## New Modules

| Module | Responsibility |
|---|---|
| monitoring/measurement_window.py | Consecutive measurement windows |
| monitoring/processing_job.py | Immutable processing job model |
| monitoring/processing_worker.py | Background traffic processing |
| monitoring/result_handler.py | Database persistence and event publication |
| monitoring/notification_reader.py | Completed-file notification validation |
| monitoring/live_pipeline.py | Unified monitoring orchestration |
| tests/live_pipeline_tester.py | Automated regression tests |

## Architecture

Live network traffic
    -> Dumpcap continuous capture
    -> Completed-file notification
    -> Notification validation
    -> Measurement window
    -> Processing job
    -> Background worker
    -> TShark traffic analysis
    -> Persistent result handler
    -> SQLite database and event queue

## Technical Improvements

### Completed-File Notifications

Integrated Dumpcap printname notifications to identify
completed capture files without relying on file polling
or newest-file exclusion heuristics.

### Adaptive Measurement Windows

Implemented consecutive UTC measurement windows using
monotonic elapsed time and observed notification boundaries.

This supports variable capture rotation intervals and
partial measurement windows.

### Background Processing

Implemented a bounded processing queue and a dedicated
worker thread.

The worker supports ordered processing, duplicate rejection,
failure accounting and graceful queue draining.

### Automatic Persistence

Connected processed traffic measurements to the SQLite
monitoring repository.

Measurements are persisted before event publication.

Event queue rejection does not discard persisted measurements.

### Unified Monitoring Pipeline

Implemented a reusable, single-session orchestration class
with the following public methods:

- run()
- request_stop()
- statistics()
- drain_events()

The blocking run method is intended to execute outside
the graphical application's main thread.

## Live Integration Experiment

A controlled 65-second live monitoring experiment
produced the following results:

| Metric | Result |
|---|---:|
| Configured capture duration | 65 seconds |
| Packets analyzed | 14678 |
| Frame bytes analyzed | 14184436 |
| Completed-file notifications | 21 |
| Successfully processed files | 21 |
| Persisted measurements | 21 |
| Published events | 21 |
| Measurements during active capture | 20 |
| Failed processing jobs | 0 |
| Rejected processing jobs | 0 |
| Orchestration errors | 0 |
| Database integrity | OK |
| Foreign key violations | 0 |
| Capture return code | 0 |

All 14 integration checks passed.

Both time-based and apparent size-based file rotation
were observed during the experiment.

## Permanent Pipeline Verification

A separate 20-second test of the reusable pipeline produced:

- 1939 packets analyzed
- 1952023 frame bytes analyzed
- 8 completed capture notifications
- 8 processed files
- 8 persisted measurements
- 8 published events
- Zero failed or rejected processing jobs
- Successful database finalization

All 16 verification checks passed.

## External Stop Request

Verified that an external thread can request monitoring
shutdown while capture and processing are active.

The pipeline processed remaining notifications, drained
pending jobs and finalized the database run.

## Failure Handling

Verified rejection of a nonexistent network interface
before creation of a database run or capture process.

Notification validation checks included:

- Missing files
- Files outside the session directory
- Invalid filenames
- Symbolic links
- Missing sequence numbers
- Duplicate notifications

## Defect Resolved

The initial persistence integration supplied datetime
objects to an interface expecting timestamp strings.

Corrected the integration using format_timestamp().

Added regression coverage for timestamp conversion
and successful database persistence.

## Automated Regression Testing

| Test category | New tests |
|---|---:|
| Measurement windows | 7 |
| Processing worker | 4 |
| Notification reader | 6 |
| Database persistence | 5 |
| Pipeline lifecycle | 4 |
| Total | 26 |

Developer-reported regression results:

- Original MVP checks: 132 passed
- Version 2 automated tests: 141 passed
- Cumulative regression checks: 273 passed

## Security and Privacy

- Capture performed without root execution
- Specific network interface required
- Promiscuous capture disabled
- Capture directories restricted to the local user
- Notification paths validated
- Symbolic links rejected
- Live integration tests used temporary databases
- No additional third-party dependencies introduced
- Existing stable application architecture preserved

## Known Limitations

- Measurement boundaries are notification-observed estimates.
- Exact capture timing is not guaranteed.
- Packet-drop accounting is not yet implemented.
- Capture rotation can remove files before processing.
- Database persistence and event publication are not atomic.
- Persistent crash recovery is not implemented.
- Exceptional shutdown paths require further hardening.
- Shutdown waits can exceed nominal timeout values.
- Long-duration performance has not been established.
- Historical capture retention requires further management.
- The graphical interface is not yet connected to the pipeline.

## Day 05 Preview

- Real-time graphical monitoring dashboard
- Packet rate visualization
- Bandwidth visualization
- Start and stop monitoring controls
- Dynamic monitoring statistics
- Background GUI integration
- Monitoring status indicators
