# Day 16 - Machine Learning Anomaly Detection Engine

## Development Objective

Implement a reproducible, local-first machine learning engine
for statistical network anomaly detection using Isolation Forest.

The engine operates without paid APIs, external inference
services, or transmission of historical network measurements.

## Architecture

Historical measurements or synthetic observations
    -> Feature extraction
    -> Feature validation
    -> Dataset preparation
    -> Model input validation
    -> Isolation Forest training
    -> Model metadata
    -> Anomaly scoring
    -> Structured anomaly evidence
    -> Evaluation and reporting

## Implemented Modules

| Module | Responsibility |
|---|---|
| model_config.py | Validated model configuration |
| model_input_validator.py | Defensive numerical input validation |
| model_metadata.py | Immutable training metadata |
| model_trainer.py | Local Isolation Forest training |
| anomaly_result.py | Structured anomaly evidence |
| anomaly_scorer.py | Validated statistical classification |
| evaluation_metrics.py | Binary classification metrics |
| synthetic_evaluator.py | Controlled synthetic evaluation |
| historical_evaluator.py | Session-aware historical evaluation |

## Model Configuration

- Algorithm: Isolation Forest
- Model schema version: 1
- Feature schema version: 1
- Isolation trees: 100
- Default contamination: 0.05
- Random seed: 42
- Maximum samples per tree: 256
- Worker count: 1
- Bootstrap: disabled
- Warm start: disabled

## Core Network Features

1. Packets per second
2. Bytes per second
3. Average packet size

The features describe aggregate network behavior rather
than packet payload contents.

Bytes per second is mathematically related to packet rate
and average packet size. Feature redundancy requires
continued investigation.

## Defensive Model Input Validation

The numerical validation boundary checks:

- FeatureMatrix object compatibility.
- Two-dimensional numerical structure.
- Exact feature ordering.
- Float64 numerical representation.
- Finite and nonnegative values.
- Supported numerical bounds.
- Configured observation limits.
- Positive metric and monitoring session identifiers.
- Duplicate metric identifiers.

Constant training matrices are rejected because they do
not provide meaningful feature variation.

## Model Metadata

Each trained model includes:

- Unique model identifier.
- Algorithm and schema versions.
- Feature profile and feature names.
- Training source.
- UTC training timestamp.
- Training observation and session counts.
- Isolation tree count.
- Samples per tree.
- Decision offset.
- Training duration.
- Dependency versions.
- Model configuration.

Metadata is immutable. The underlying fitted estimator
remains mutable and must be managed carefully.

## Anomaly Scoring

The engine generates raw Isolation Forest scores and
decision scores.

Decision score below zero:
    Statistically anomalous observation.

Decision score greater than or equal to zero:
    Statistically normal observation.

Anomaly margin:
    Maximum of zero and negative decision score.

Anomaly margins are not attack probabilities or security
severity ratings.

## Structured Evidence

Each observation retains:

- Metric identifier.
- Monitoring session identifier.
- Model identifier.
- Training source.
- Observation source.
- Feature names and numerical values.
- Raw anomaly score.
- Decision score.
- Anomaly margin.
- Statistical classification.

Anomalous observations can be ranked by decision score.

## Controlled Synthetic Benchmark

Training seed: 42
Testing seed: 2027

Training observations: 400 normal observations.
Testing observations: 800 observations.

Testing distribution:

- 400 normal observations.
- 400 labeled anomalous observations.

Only normal synthetic observations were used for training.

### Confusion Matrix

| Actual / Predicted | Normal | Anomalous |
|---|---:|---:|
| Normal | 373 | 27 |
| Anomalous | 0 | 400 |

### Performance Metrics

| Metric | Result |
|---|---:|
| Accuracy | 96.625% |
| Precision | 93.68% |
| Recall | 100.00% |
| F1-score | 96.74% |
| Specificity | 93.25% |
| False-positive rate | 6.75% |
| False-negative rate | 0.00% |

Observed training duration: 0.131 seconds.
Observed scoring duration: 0.015 seconds.

Timing measurements are environment-specific.

### Category-Level Results

| Category | Expected label | Flagged observations |
|---|---|---:|
| Idle | Normal | 0/100 |
| Web browsing | Normal | 0/100 |
| Video streaming | Normal | 3/100 |
| File transfer | Normal | 24/100 |
| High packet rate | Anomalous | 100/100 |
| High bandwidth | Anomalous | 100/100 |
| Small packet pattern | Anomalous | 100/100 |
| Large packet pattern | Anomalous | 100/100 |

File transfers account for most synthetic false positives.

## Synthetic Seed Robustness

Five additional testing seeds were evaluated while
retaining the original training seed and configuration.

| Seed | Accuracy | Recall | False-positive rate |
|---|---:|---:|---:|
| 100 | 97.38% | 100% | 5.25% |
| 200 | 97.12% | 100% | 5.75% |
| 300 | 96.88% | 100% | 6.25% |
| 400 | 97.12% | 100% | 5.75% |
| 500 | 97.00% | 100% | 6.00% |

Additional testing observations: 4000.

Mean accuracy: 97.10%.
Mean precision: 94.52%.
Mean recall: 100.00%.
Mean F1-score: 97.18%.
Mean false-positive rate: 5.80%.

Combined synthetic evaluation:

- Testing observations: 4800.
- True positives: 2400.
- True negatives: 2257.
- False positives: 143.
- False negatives: 0.
- Accuracy: approximately 97.02%.
- False-positive rate: approximately 5.96%.

These results measure consistency within predefined
synthetic distributions, not real-world attack detection.

## Contamination Sensitivity

| Contamination | Accuracy | Recall | FPR |
|---|---:|---:|---:|
| 1.00% | 94.12% | 89.25% | 1.00% |
| 2.50% | 98.38% | 98.75% | 2.00% |
| 5.00% | 96.62% | 100.00% | 6.75% |
| 7.50% | 94.75% | 100.00% | 10.50% |
| 10.00% | 94.25% | 100.00% | 11.50% |

The 2.5% configuration is a candidate for future
independent validation.

The default remains 5% contamination.

The sensitivity experiment reused the original synthetic
benchmark and is exploratory rather than independent
final validation.

## Historical Evaluation

The historical dataset was partitioned by monitoring
session, with no shared session or metric identifiers
between training and testing partitions.

| Partition | Observations | Normal | Anomalous |
|---|---:|---:|---:|
| Training | 309 | 293 | 16 |
| Testing | 131 | 82 | 49 |

Training anomaly rate: approximately 5.18%.
Testing anomaly rate: approximately 37.40%.

The elevated testing anomaly rate indicates a need for
further investigation of baseline coverage and differences
between monitoring sessions.

Historical observations are unlabeled. Their anomaly rates
cannot establish precision, recall, accuracy, false-positive
rates, or confirmed attack counts.

## Reproducibility

Repeated training with identical data and configuration
produced identical decision scores in the tested software
environment.

Maximum observed score difference: 0.0.

Unique model identifiers distinguish independent training
operations.

Cross-version and cross-platform numerical reproducibility
has not been established.

## Automated Regression Testing

New permanent test modules:

- tests/ml_model_tester.py
- tests/ml_scoring_tester.py
- tests/ml_evaluation_tester.py

New permanent tests: 74.
Total V2 tests executed: 1145.
Reported failures: 0.
Reported errors: 0.
Observed execution duration: 108.166 seconds.

Historical evaluator regression tests use controlled
fixtures rather than personal historical records.

## Security and Privacy

- Model training and scoring are performed locally.
- No paid inference APIs are required.
- Raw network captures are not model training inputs.
- Historical feature loading uses read-only queries.
- No model artifacts are serialized in this phase.
- Untrusted pickle and joblib loading are not supported.
- Personal datasets and network captures must remain private.
- Statistical anomalies are not confirmed security threats.
- Automatic blocking and remediation are not implemented.

## Known Limitations

- Synthetic behavior distributions are simplified.
- Synthetic testing has an artificial class balance.
- Synthetic labels do not establish actual attack activity.
- Additional seeds reuse the same behavioral distributions.
- Synthetic training variability has not been evaluated.
- Historical measurements do not have verified labels.
- Historical baseline coverage remains limited.
- File-transfer false positives require investigation.
- The historical partition is not a chronological split.
- Session separation does not guarantee network independence.
- The estimator remains mutable.
- Source labels are supplied by callers.
- Undefined evaluation ratios return zero.
- Persistent model management is not implemented.
- Live anomaly detection is not yet integrated.
- The graphical anomaly dashboard is not yet implemented.

## Next Development Phase

Day 17 will focus on controlled model lifecycle management,
safe persistence design, historical baseline improvements,
and preparation for application integration.

Model evaluation findings must remain visible to users,
and statistical classifications must not be presented as
confirmed cyberattacks.
