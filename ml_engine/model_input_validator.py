"""Defensive validation of numerical anomaly model inputs."""

import numpy as np

from ml_engine.feature_config import FeatureConfig

from ml_engine.preprocessing import FeatureMatrix


class ModelInputError(ValueError):
    """Raised when model input violates its data contract."""


def validate_model_input(
    matrix,
    feature_config,
    minimum_rows=1,
    maximum_rows=100_000
):

    if not isinstance(feature_config, FeatureConfig):

        raise ModelInputError(
            "Invalid feature configuration"
        )

    if (
        type(minimum_rows) is not int
        or type(maximum_rows) is not int
        or not 1 <= minimum_rows <= maximum_rows <= 1_000_000
    ):

        raise ModelInputError(
            "Invalid model input row limits"
        )

    if not isinstance(matrix, FeatureMatrix):

        raise ModelInputError(
            "Expected a FeatureMatrix instance"
        )

    values = matrix.values

    if not isinstance(values, np.ndarray):

        raise ModelInputError(
            "Model values must be a NumPy array"
        )

    if values.ndim != 2:

        raise ModelInputError(
            "Model input must be two-dimensional"
        )

    rows, columns = values.shape

    if not minimum_rows <= rows <= maximum_rows:

        raise ModelInputError(
            "Model input row count is outside permitted limits"
        )

    if columns != feature_config.feature_count:

        raise ModelInputError(
            "Unexpected number of model features"
        )

    if (
        type(matrix.feature_names) is not tuple
        or matrix.feature_names != feature_config.feature_names
    ):

        raise ModelInputError(
            "Feature names or feature ordering mismatch"
        )

    if values.dtype != np.dtype(np.float64):

        raise ModelInputError(
            "Model input must use float64 values"
        )

    if not np.isfinite(values).all():

        raise ModelInputError(
            "Model input contains non-finite values"
        )

    if np.any(values < 0):

        raise ModelInputError(
            "Model input contains negative values"
        )

    if np.any(values > 1e30):

        raise ModelInputError(
            "Model input exceeds supported numerical limits"
        )

    for identifiers, name in (
        (matrix.metric_ids, "metric_ids"),
        (matrix.run_ids, "run_ids")
    ):

        if type(identifiers) is not tuple:

            raise ModelInputError(
                f"{name} must be a tuple"
            )

        if len(identifiers) != rows:

            raise ModelInputError(
                f"{name} length does not match input rows"
            )

        if any(
            type(identifier) is not int
            or not 1 <= identifier <= 2**63 - 1
            for identifier in identifiers
        ):

            raise ModelInputError(
                f"{name} contains invalid identifiers"
            )

    if len(set(matrix.metric_ids)) != rows:

        raise ModelInputError(
            "Duplicate metric identifiers detected"
        )

    return matrix
