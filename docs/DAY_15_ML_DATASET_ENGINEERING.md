# Day 15 - Machine Learning Dataset Engineering

## Objective

Establish a validated, reproducible and privacy-conscious
machine learning data pipeline for NetSentry AI v2.0.

## Architecture

Historical SQLite measurements
    -> Historical feature repository
    -> Feature extraction
    -> Strict feature validation
    -> Session-aware dataset construction
    -> Numerical preprocessing
    -> Machine learning feature matrices

Synthetic behavioral observations use the same feature
extraction and validation components but remain separate
from historical observations.

## Dependencies

The machine learning environment includes:

- NumPy
- Pandas
- SciPy
- Scikit-learn
- Joblib

Dependency versions are pinned in requirements.txt.

## Feature Engineering

Feature schema version: 1

Core profile:

- Packets per second
- Bytes per second
- Average packet size

Extended profile:

- All three core features
- Endpoint count
- Connection count
- Endpoints per second
- Connections per second
- Mapped packet ratio
- Mapped byte ratio

Feature records are immutable and explicitly validated.

Invalid identifiers, timestamps, durations, counters,
feature dimensions and non-finite values are rejected.

## Historical Feature Repository

Historical retrieval uses parameterized SQLite queries.

The repository enables SQLite query-only mode and retrieves
eligible observations from stopped monitoring sessions.

The extended profile requires corresponding topology data.

Missing topology is not replaced with artificial zero values.

Dataset resource limits reject oversized results rather
than silently truncating them.

## Verified Historical Dataset

Historical measurements: 1478

Core eligible observations: 1473
Core accepted observations: 1473
Core rejected observations: 0
Core monitoring sessions: 19

Extended eligible observations: 31
Extended accepted observations: 31
Extended rejected observations: 0
Extended monitoring sessions: 2

Both profiles achieved 100 percent acceptance among
retrieved eligible observations.

## Dataset Construction

The dataset builder separates complete monitoring sessions
between training and testing partitions.

Configuration:

- Random seed: 42
- Test session fraction: 0.25
- Maximum training observations per session: 100
- Minimum training observations: 100
- Minimum testing observations: 20
- Minimum monitoring sessions: 4

Verified partition:

- Original observations: 1473
- Training observations: 309
- Testing observations: 131
- Training sessions: 14
- Testing sessions: 5
- Excluded training observations: 1033
- Retained observations: 440

Training and testing sessions do not overlap.

Testing sessions are preserved without sampling.

Sampling reduces the influence of the dominant historical
monitoring session without modifying the source database.

## Numerical Preprocessing

Numerical matrices use NumPy float64 representation.

Training matrix dimensions: 309 x 3
Testing matrix dimensions: 131 x 3

The matrices are backed by read-only buffers.

Evidence identifiers are preserved separately from
numerical model inputs.

No missing-value imputation, feature scaling or outlier
removal is applied in the initial preprocessing pipeline.

Pandas compatibility has been verified.

## Feature Correlation

Observed training correlations:

- Packet rate and byte rate: 0.992
- Packet rate and average packet size: 0.622
- Byte rate and average packet size: 0.646

Future model experiments should investigate whether
the strongly correlated rate features are redundant.

## Synthetic Behavioral Dataset

The synthetic generator produces deterministic observations
using a configurable random seed.

Eight behavioral categories are supported:

1. Idle network
2. Web browsing
3. Video streaming
4. File transfer
5. High packet-rate anomaly
6. High bandwidth anomaly
7. Small packet anomaly
8. Large packet anomaly

Verified dataset:

- Total observations: 800
- Synthetic normal observations: 400
- Synthetic anomalous observations: 400
- Observations per category: 100
- Feature dimensions: 3
- Missing values: 0

Synthetic labels describe artificial behavioral scenarios.
They are not evidence of actual malicious activity.

No network packets are transmitted by the generator.

## Defensive Engineering

Implemented protections include:

- Bounded dataset sizes
- Strict numerical validation
- Duplicate observation rejection
- Session separation checks
- Dataset accounting checks
- Read-only numerical buffers
- Immutable synthetic profile configuration
- Bounded rejection diagnostics

## Automated Testing

New permanent regression modules:

- tests/ml_feature_tester.py
- tests/ml_dataset_tester.py
- tests/ml_repository_tester.py

New permanent regression tests: 78

Complete V2 regression results:

- Test modules: 56
- Tests executed: 1071
- Failures: 0
- Errors: 0
- Skipped: 0
- Resource warnings: 0

Original MVP regression inventory: 132

Combined regression inventory: 1203

The supplied MVP summaries explicitly confirm 108 tests.
The separate 24-test security summary requires confirmation.

## Privacy

Historical data remains local.

Machine learning runtime artifacts, exported datasets and
serialized model files are excluded from version control.

Serialized model artifacts must only be loaded from
trusted sources.

Synthetic and historical identifiers must remain separate
unless source-aware identity handling is implemented.

## Limitations

Historical observations are unlabeled.

Synthetic behavioral distributions are simplified and
cannot establish real-world detection accuracy.

The extended profile currently lacks sufficient session
diversity for the default training configuration.

Session sampling reduces but does not eliminate imbalance.

Session-level splitting reduces leakage but does not
establish generalization to future network conditions.

The historical repository fixture tests use a simplified
database schema.

No trained anomaly detection model is introduced today.

## Next Development Phase

Day 16 will implement the initial Isolation Forest model,
model configuration, anomaly scoring and controlled
evaluation procedures.

Historical and synthetic evaluation results will be
reported separately.
