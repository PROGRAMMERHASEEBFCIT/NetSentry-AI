"""Session-aware machine learning dataset construction."""

import math
import random

from collections import defaultdict
from datetime import datetime

from ml_engine.dataset_config import DatasetConfig

from ml_engine.dataset_model import DatasetPartition

from ml_engine.feature_config import FeatureConfig

from ml_engine.feature_validator import validate_feature


class DatasetBuildError(ValueError):
    """Raised when a valid dataset cannot be constructed."""


class DatasetBuilder:

    def __init__(
        self,
        feature_config=None,
        dataset_config=None
    ):

        self.feature_config = (
            FeatureConfig()
            if feature_config is None
            else feature_config
        )

        self.dataset_config = (
            DatasetConfig()
            if dataset_config is None
            else dataset_config
        )

        if not isinstance(
            self.feature_config,
            FeatureConfig
        ):

            raise DatasetBuildError(
                "Invalid feature configuration."
            )

        if not isinstance(
            self.dataset_config,
            DatasetConfig
        ):

            raise DatasetBuildError(
                "Invalid dataset configuration."
            )

    @staticmethod
    def ordering_key(feature):

        return (
            feature.run_id,
            datetime.fromisoformat(feature.window_start),
            feature.metric_id
        )

    def build(self, features):

        if not isinstance(features, (tuple, list)):

            raise DatasetBuildError(
                "Features must be a bounded sequence."
            )

        if len(features) > self.feature_config.maximum_dataset_rows:

            raise DatasetBuildError(
                "Dataset exceeds configured resource limit."
            )

        if not features:

            raise DatasetBuildError("Dataset is empty.")

        groups = defaultdict(list)

        seen_ids = set()

        for feature in features:

            validate_feature(
                feature,
                self.feature_config
            )

            if feature.metric_id in seen_ids:

                raise DatasetBuildError(
                    "Duplicate metric identifier."
                )

            seen_ids.add(feature.metric_id)

            groups[feature.run_id].append(feature)

        sessions = sorted(groups)

        if len(sessions) < self.dataset_config.minimum_sessions:

            raise DatasetBuildError(
                "Insufficient independent monitoring sessions."
            )

        for group in groups.values():

            group.sort(key=self.ordering_key)

        rng = random.Random(
            self.dataset_config.random_seed
        )

        rng.shuffle(sessions)

        test_session_count = math.ceil(
            len(sessions)
            * self.dataset_config.test_fraction
        )

        test_session_count = min(
            max(1, test_session_count),
            len(sessions) - 1
        )

        test_sessions = set(
            sessions[:test_session_count]
        )

        training_sessions = set(
            sessions[test_session_count:]
        )

        training = []

        testing = []

        excluded = 0

        for session in sorted(training_sessions):

            group = groups[session]

            limit = (
                self.dataset_config
                .maximum_training_rows_per_session
            )

            if len(group) > limit:

                selected = rng.sample(group, limit)

                excluded += len(group) - limit

            else:

                selected = group

            training.extend(selected)

        for session in sorted(test_sessions):

            testing.extend(groups[session])

        training.sort(key=self.ordering_key)

        testing.sort(key=self.ordering_key)

        if len(training) < self.dataset_config.minimum_training_rows:

            raise DatasetBuildError(
                "Insufficient training observations."
            )

        if len(testing) < self.dataset_config.minimum_test_rows:

            raise DatasetBuildError(
                "Insufficient testing observations."
            )

        if training_sessions & test_sessions:

            raise DatasetBuildError(
                "Session leakage detected."
            )

        if len(training) + len(testing) + excluded != len(features):

            raise DatasetBuildError(
                "Dataset accounting mismatch."
            )

        return DatasetPartition(
            training=tuple(training),
            testing=tuple(testing),
            original_count=len(features),
            excluded_training_rows=excluded,
            random_seed=self.dataset_config.random_seed
        )
