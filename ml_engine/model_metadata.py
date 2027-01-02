"""Immutable metadata for trained anomaly detection models."""

from dataclasses import dataclass

from ml_engine.model_config import ModelConfig


@dataclass(frozen=True, slots=True)
class ModelMetadata:
    """Describes a trained local anomaly detection model."""

    model_id: str

    algorithm: str

    model_schema_version: int

    feature_schema_version: int

    feature_profile: str

    feature_names: tuple[str, ...]

    training_source: str

    trained_at: str

    training_rows: int

    training_sessions: int

    estimator_count: int

    samples_per_tree: int

    decision_offset: float

    training_duration_seconds: float

    sklearn_version: str

    numpy_version: str

    configuration: ModelConfig
