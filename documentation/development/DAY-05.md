# Day 5 - Live Monitoring Dashboard and Application Integration

## Development Information

- Date: 26 December 2026
- Project: NetSentry AI
- Version: 2.0.0-dev
- Branch: develop/v2.0
- Planned development allocation: 4 hours
- Development day: 5 of 30

## Objective

Integrate the continuous monitoring pipeline into a functional
desktop dashboard with live traffic visualization, background
processing, persistent measurements and safe lifecycle controls.

## Implemented Components

### Monitoring Worker

File: frontend/workers/monitoring_worker.py

- Qt background worker integration.
- Continuous monitoring pipeline execution.
- Cooperative stop requests.
- Monitoring statistics access.
- Event queue consumption.
- Error and completion signals.

### Monitoring History

File: frontend/models/monitoring_history.py

- Bounded rolling measurement history.
- Default capacity of 120 measurement points.
- Packet rate and bandwidth series.
- Cumulative packet and byte counters.
- Measurement validation.
- Cross-session and overlapping measurement protection.
- History reset between monitoring sessions.

### Live Traffic Charts

File: frontend/widgets/live_traffic_chart.py

- Dynamic packets-per-second visualization.
- Dynamic bandwidth visualization in Mbps.
- Reusable plotting component.
- Persistent curve objects.
- Dynamic axis scaling.
- Empty-series and reset handling.

### Permanent Live Monitoring Dashboard

File: frontend/pages/live_monitoring.py

- Network interface selection.
- Interface refresh controls.
- Explicit monitoring authorization.
- Start and Stop controls.
- Six monitoring statistics cards.
- Packet rate and bandwidth graphs.
- Background measurement delivery.
- Processing and monitoring status information.
- Dashboard reset between sessions.

### Main Window Integration

File: frontend/main_window.py

- Added Live Monitoring as the eighth application page.
- Preserved the original seven application pages.
- Application-level capture conflict protection.
- Coordination of fixed-duration and continuous monitoring.
- Safe shutdown requests during continuous monitoring.
- Control restoration following monitoring completion.
- Page-specific monitoring control visibility.
- Differentiated fixed and continuous capture buttons.

## Architecture

Authorized network interface
    -> dumpcap continuous capture
    -> Rotating capture files
    -> Notification reader
    -> Background processing worker
    -> Traffic collector
    -> Measurement publisher
    -> SQLite persistence
    -> Bounded event queue
    -> Qt monitoring worker
    -> Monitoring history
    -> Live graphical dashboard

## Live Monitoring Experiment

A real network monitoring prototype produced:

- Total packets: 12319
- Total traffic: 13228457 bytes
- Persisted measurements: 19
- Published events: 19
- Consumed events: 19
- Graph history points: 19
- Failed processing jobs: 0
- Rejected events: 0
- Pending events after completion: 0
- Final monitoring status: stopped

Database integrity and foreign key checks passed.

The permanent dashboard was subsequently integrated into the
main application, and live graph updates were user-confirmed.

## UI Issue and Resolution

The original integration displayed fixed-duration capture controls
and continuous monitoring controls together.

This created ambiguity because both monitoring engines used
similar Start Monitoring button labels.

The issue was resolved by hiding the fixed-duration capture panel
on the Live Monitoring page and differentiating the button labels.

## Automated Testing

File: tests/live_dashboard_tester.py

New automated tests:

- Monitoring history: 7
- Live traffic charts: 6
- Live dashboard: 8
- Main window integration: 8

Total new tests: 29

All 29 tests passed in the standalone automated test execution.

Full regression inventory:

- Original MVP checks: 132
- Previous v2.0 tests: 141
- New Day 5 tests: 29
- Total: 302

The full regression execution, database verification and resource
cleanup were reported successful by the developer.

## Security and Privacy

- Monitoring requires explicit user authorization.
- Capture processing remains local.
- No paid APIs introduced.
- No new third-party dependencies introduced.
- Fixed and continuous monitoring are mutually exclusive within
  the application instance.
- Runtime capture data must remain excluded from version control.

## Known Limitations

- Measurement windows are based on observed capture notifications.
- Long-duration stability requires further testing.
- Complete worker failure recovery remains outstanding.
- Application shutdown during active continuous monitoring
  requires another close attempt after cleanup.
- Global capture retention policies require further development.
- Continuous protocol analytics and security detection are
  not yet integrated into the live dashboard.
- Automated tests do not establish complete lifecycle coverage
  or the absence of all memory leaks.
- Application-level capture protection does not coordinate
  independently launched application instances.

## Next Development Day

Day 6 will focus on live security detection, alert generation
and notification architecture.

## Conclusion

Day 5 establishes a functional continuous network monitoring
dashboard integrated into the NetSentry AI desktop application.

The project now provides live traffic visualization alongside
its existing fixed-duration network analysis capabilities.
