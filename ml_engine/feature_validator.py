"""Strict validation of network feature records."""

import math

from datetime import datetime

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile,
    FEATURE_SCHEMA_VERSION
)

from ml_engine.feature_model import NetworkFeature


class FeatureValidationError(ValueError):
    """Raised when a network feature record is invalid."""


def validate_number(value, name):

    if (
        type(value) not in (int, float)
        or not 0 <= value <= 1e30
        or not math.isfinite(value)
    ):

        raise FeatureValidationError(
            f"Invalid numeric value: {name}"
        )


def validate_integer(value, name, minimum=0):

    if (
        type(value) is not int
        or not minimum <= value <= 2**63 - 1
    ):

        raise FeatureValidationError(
            f"Invalid integer: {name}"
        )


def validate_timestamp(value, name):

    if not isinstance(value, str):

        raise FeatureValidationError(
            f"Invalid timestamp: {name}"
        )

    try:

        timestamp = datetime.fromisoformat(value)

        if timestamp.utcoffset() is None:

            raise ValueError("Timezone required")

    except (ValueError, OverflowError) as error:

        raise FeatureValidationError(
            f"Invalid timestamp: {name}"
        ) from error

    return timestamp


def validate_feature(feature, config=None):

    if config is None:

        config = FeatureConfig()

    if not isinstance(config, FeatureConfig):

        raise FeatureValidationError(
            "Invalid feature configuration."
        )

    if not isinstance(feature, NetworkFeature):

        raise FeatureValidationError(
            "Invalid feature record."
        )

    validate_integer(feature.metric_id, "metric_id", 1)

    validate_integer(feature.run_id, "run_id", 1)

    validate_integer(feature.packet_count, "packet_count")

    validate_integer(feature.byte_count, "byte_count")

    validate_number(
        feature.duration_seconds,
        "duration_seconds"
    )

    if feature.duration_seconds < config.minimum_window_seconds:

        raise FeatureValidationError(
            "Measurement window is too short."
        )

    if feature.packet_count == 0 and feature.byte_count != 0:

        raise FeatureValidationError(
            "Empty traffic cannot contain bytes."
        )

    start = validate_timestamp(
        feature.window_start,
        "window_start"
    )

    end = validate_timestamp(
        feature.window_end,
        "window_end"
    )

    if end <= start:

        raise FeatureValidationError(
            "Invalid measurement interval."
        )

    if not math.isclose(
        (end - start).total_seconds(),
        feature.duration_seconds,
        rel_tol=1e-6,
        abs_tol=1e-6
    ):

        raise FeatureValidationError(
            "Measurement duration mismatch."
        )

    if (
        type(feature.schema_version) is not int
        or feature.schema_version != FEATURE_SCHEMA_VERSION
    ):

        raise FeatureValidationError(
            "Unsupported feature schema."
        )

    if (
        not isinstance(feature.profile, FeatureProfile)
        or feature.profile != config.profile
    ):

        raise FeatureValidationError(
            "Feature profile mismatch."
        )

    if type(feature.values) is not tuple:

        raise FeatureValidationError(
            "Feature values must be immutable."
        )

    if len(feature.values) != config.feature_count:

        raise FeatureValidationError(
            "Incorrect feature dimensions."
        )

    for name, value in zip(
        config.feature_names,
        feature.values
    ):

        validate_number(value, name)

    expected = (
        feature.packet_count / feature.duration_seconds,
        feature.byte_count / feature.duration_seconds,
        feature.byte_count / feature.packet_count
        if feature.packet_count else 0.0
    )

    for actual, calculated in zip(
        feature.values[:3],
        expected
    ):

        if not math.isclose(
            actual,
            calculated,
            rel_tol=1e-9,
            abs_tol=1e-9
        ):

            raise FeatureValidationError(
                "Inconsistent core feature calculation."
            )

    if feature.profile == FeatureProfile.EXTENDED:

        endpoints = feature.values[3]

        connections = feature.values[4]

        if endpoints != int(endpoints):

            raise FeatureValidationError(
                "Endpoint count must be integral."
            )

        if connections != int(connections):

            raise FeatureValidationError(
                "Connection count must be integral."
            )

        if not math.isclose(
            feature.values[5],
            endpoints / feature.duration_seconds,
            rel_tol=1e-9,
            abs_tol=1e-9
        ):

            raise FeatureValidationError(
                "Inconsistent endpoint rate."
            )

        if not math.isclose(
            feature.values[6],
            connections / feature.duration_seconds,
            rel_tol=1e-9,
            abs_tol=1e-9
        ):

            raise FeatureValidationError(
                "Inconsistent connection rate."
            )

        if any(value > 1 for value in feature.values[7:]):

            raise FeatureValidationError(
                "Mapping ratios cannot exceed one."
            )

        if feature.packet_count == 0 and any(feature.values[3:]):

            raise FeatureValidationError(
                "Empty traffic cannot contain topology activity."
            )

        if feature.byte_count == 0 and feature.values[8] != 0:

            raise FeatureValidationError(
                "Invalid mapped byte ratio."
            )

    return feature
