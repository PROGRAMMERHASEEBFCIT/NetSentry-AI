# ADR-001: NetSentry AI v2.0 Architecture

## Status

Accepted - December 25, 2026

## Architectural Decisions

- Modular monolithic architecture.
- Isolated development using Git Worktrees.
- Independent Python virtual environments.
- SQLite with versioned database migrations.
- Repository pattern for database operations.
- Backward compatibility with existing functionality.
- Deterministic synthetic regression testing.
- Local-first AI processing.
- Least-privilege security controls.

## Implemented Infrastructure

- Database migration manager.
- Continuous monitoring database schema.
- Monitoring repository.
- Automatic database initialization and upgrades.
- Monitoring, intelligence, integrations,
  investigations and core packages.
- Dedicated synthetic AI regression fixture.
- Database unit and integration tests.

## Planned Features

- Continuous network monitoring.
- Real-time traffic visualization.
- Network topology and device inventory.
- Suricata IDS integration.
- Machine learning anomaly detection.
- Security event correlation.
- Incident investigation.
- Evidence-backed AI analysis.
- Automated CI/CD and release packaging.

## Rationale

Maintainability, privacy, reproducibility,
resource efficiency and deployment simplicity.

## Outstanding Engineering Tasks

- Database timestamp consistency.
- Concurrent database access testing.
- Capture process lifecycle management.
- Bounded processing queues.
- Storage retention policies.
- Crash recovery.
- Updated release packaging.

## Day 1 Testing

- Original regression checks: 132 reported passed.
- New database automated tests: 17 passed.
- Total: 149 reported passing checks.
- Database integrity: OK.
- Foreign key violations: Zero.
