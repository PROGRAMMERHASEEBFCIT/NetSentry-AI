# NetSentry AI v2.0 - Day 03

## Development Information

- Date: 25 December 2026
- Branch: develop/v2.0
- Development stage: Continuous Monitoring Foundation
- Status: Implementation and regression testing completed

## Objectives

Establish the foundational infrastructure for continuous
network monitoring, rotating packet captures, traffic
measurement, incremental processing and event publication.

## Implemented Components

| Module | Responsibility |
|---|---|
| capture_config.py | Validated capture configuration |
| capture_controller.py | Continuous capture process management |
| monitoring_engine.py | Monitoring lifecycle coordination |
| traffic_metrics.py | Validated numerical traffic measurements |
| traffic_collector.py | TShark-based traffic aggregation |
| capture_tracker.py | Incremental capture file tracking |
| measurement_publisher.py | Database persistence and event publication |

## Continuous Capture Architecture

The capture controller manages Dumpcap as a non-root
background process with time-based and size-based rotation
configuration.

Each capture session receives a unique identifier and a
private capture directory.

Capture configuration includes validation of interface names,
rotation intervals, file sizes and retention limits.

Time-based rotation and file retention were verified through
controlled live capture experiments.

Size-triggered rotation remains to be independently tested.

## Monitoring Lifecycle

The monitoring engine coordinates the following states:

- IDLE
- STARTING
- RUNNING
- STOPPING
- FAILED

Lifecycle transitions generate standardized internal events.

Startup failure, failure recovery, normal shutdown and
unexpected process termination handling were tested.

## Traffic Measurement

The traffic collector extracts frame lengths using TShark
and calculates:

- Packet count
- Traffic byte count
- Packets per second
- Bits per second
- Average packet size

Empty captures are handled without division errors.

Rates calculated using configured rotation intervals are
nominal estimates rather than exact live measurements.

## Incremental Processing

The capture tracker identifies rotating capture files
through sequence numbers.

It prevents repeated processing within a tracker instance
and identifies gaps in processed file sequences.

Missing capture files are not equivalent to dropped packets.

The newest-file exclusion mechanism is a preliminary
completion heuristic.

## Database and Event Integration

The measurement publisher validates measurement windows,
persists traffic measurements in SQLite and publishes
standardized traffic events.

Database persistence occurs before event publication.

Controlled testing confirmed that a rejected event caused
by a full event queue does not remove the stored measurement.

Automatic live capture-to-database integration remains
scheduled for subsequent development.

## Experimental Verification

Controlled capture experiments verified:

- Non-root continuous packet capture
- Time-based file rotation
- Ring-buffer file retention
- Private capture directory permissions
- Private capture file permissions
- Non-root TShark analysis
- Capture process shutdown
- Incremental file discovery
- Duplicate processing prevention
- Missing sequence detection

One retained capture experiment produced 26 packets
and 2551 traffic bytes.

A separate retained capture experiment produced 17 packets
and 2002 traffic bytes across three retained files.

These measurements represent retained files rather than
complete monitoring sessions.

## Automated Testing

| Component | Test methods |
|---|---:|
| Capture configuration | 5 |
| Capture controller | 4 |
| Monitoring engine | 5 |
| Traffic metrics | 5 |
| Traffic collector | 5 |
| Capture tracker | 5 |
| Measurement publisher | 5 |
| Total new tests | 34 |

## Regression Results

| Test suite | Checks |
|---|---:|
| Original network analysis pipeline | 20 |
| Security detection | 24 |
| Edge case handling | 25 |
| AI factual accuracy | 23 |
| AI response validation | 16 |
| Historical intelligence | 24 |
| Previous v2.0 automated tests | 81 |
| Day 3 automated tests | 34 |
| Total cumulative checks | 247 |

All regression tests were reported passing by the developer.

## Resolved Testing Issue

The capture configuration test incorrectly expected a
ValueError when a Boolean rotation interval was supplied.

The implementation correctly raised TypeError.

The test was corrected without weakening production
configuration validation.

## Security and Privacy

- Packet capture operates without running the application as root.
- Promiscuous mode is disabled.
- Capture directories and files use restrictive permissions.
- AppArmor enforcement remains enabled.
- Local AppArmor rules were extended for authorized capture paths.
- Capture files and runtime databases remain excluded from Git.
- Synthetic database tests use isolated temporary databases.
- No paid APIs or external AI services were introduced.

## Known Limitations

- Exact live measurement boundaries are not yet implemented.
- Completed-file notifications require further improvement.
- Capture files may disappear during ring-buffer rotation.
- File-processing checkpoints are not persistent across restarts.
- Event delivery is not guaranteed when the queue is full.
- Database persistence and event publication are not atomic.
- Historical capture directories require a retention policy.
- Size-triggered rotation requires independent verification.
- Packet loss statistics are not yet available.
- Long-duration monitoring performance remains unverified.
- Continuous monitoring is not yet integrated into the GUI.
- Automatic live measurement persistence is not yet connected.

## Day 04 Objectives

- Reliable completed-file handoff
- Background packet processing
- Accurate traffic measurement windows
- Continuous traffic aggregation
- Automatic database integration
- Event-driven monitoring pipeline
- Improved monitoring reliability

## Conclusion

Day 3 established the foundational continuous monitoring
components required for the next stage of NetSentry AI v2.0.

The components have been individually tested and selected
integration paths have been verified.

Further development will connect these components into
a reliable real-time monitoring pipeline.
