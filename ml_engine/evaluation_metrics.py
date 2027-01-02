"""Binary classification metrics for controlled anomaly evaluation."""

from dataclasses import dataclass, asdict

from ml_engine.anomaly_result import AnomalyBatchResult


class EvaluationError(ValueError):
    """Raised when evaluation inputs are inconsistent."""


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:

    total_observations: int

    true_positives: int

    true_negatives: int

    false_positives: int

    false_negatives: int

    @staticmethod
    def _divide(numerator, denominator):

        return (
            numerator / denominator
            if denominator
            else 0.0
        )

    @property
    def accuracy(self):

        return self._divide(
            self.true_positives + self.true_negatives,
            self.total_observations
        )

    @property
    def precision(self):

        return self._divide(
            self.true_positives,
            self.true_positives + self.false_positives
        )

    @property
    def recall(self):

        return self._divide(
            self.true_positives,
            self.true_positives + self.false_negatives
        )

    @property
    def specificity(self):

        return self._divide(
            self.true_negatives,
            self.true_negatives + self.false_positives
        )

    @property
    def false_positive_rate(self):

        return self._divide(
            self.false_positives,
            self.false_positives + self.true_negatives
        )

    @property
    def false_negative_rate(self):

        return self._divide(
            self.false_negatives,
            self.false_negatives + self.true_positives
        )

    @property
    def f1_score(self):

        return self._divide(
            2 * self.precision * self.recall,
            self.precision + self.recall
        )

    @property
    def balanced_accuracy(self):

        return (
            self.recall + self.specificity
        ) / 2

    @property
    def confusion_matrix(self):

        return (
            (
                self.true_negatives,
                self.false_positives
            ),
            (
                self.false_negatives,
                self.true_positives
            )
        )

    def to_dict(self):

        result = asdict(self)

        result.update({
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "specificity": self.specificity,
            "f1_score": self.f1_score,
            "balanced_accuracy": self.balanced_accuracy,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "confusion_matrix": self.confusion_matrix
        })

        return result


def evaluate_predictions(labels, predictions):

    if (
        type(labels) not in (tuple, list)
        or type(predictions) not in (tuple, list)
    ):

        raise EvaluationError(
            "Labels and predictions must be lists or tuples"
        )

    if (
        not labels
        or len(labels) != len(predictions)
        or len(labels) > 1_000_000
    ):

        raise EvaluationError(
            "Invalid evaluation input dimensions"
        )

    for values in (labels, predictions):

        if any(
            type(value) is not int
            or value not in (0, 1)
            for value in values
        ):

            raise EvaluationError(
                "Evaluation values must be binary integers"
            )

    tp = tn = fp = fn = 0

    for actual, predicted in zip(labels, predictions):

        if actual == 1 and predicted == 1:

            tp += 1

        elif actual == 0 and predicted == 0:

            tn += 1

        elif actual == 0 and predicted == 1:

            fp += 1

        else:

            fn += 1

    return EvaluationMetrics(
        total_observations=len(labels),
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn
    )


def evaluate_synthetic_batch(batch, observations):

    if not isinstance(batch, AnomalyBatchResult):

        raise EvaluationError(
            "Expected an anomaly batch result"
        )

    if (
        type(observations) not in (tuple, list)
        or len(observations) != batch.total_count
    ):

        raise EvaluationError(
            "Synthetic observation count mismatch"
        )

    labels = []

    predictions = []

    seen = set()

    for result, observation in zip(
        batch.results,
        observations
    ):

        feature = observation.feature

        if (
            result.observation_source != "synthetic"
            or observation.source != "synthetic"
        ):

            raise EvaluationError(
                "Evaluation requires synthetic observations"
            )

        if (
            result.metric_id != feature.metric_id
            or result.run_id != feature.run_id
            or result.feature_values != feature.values
        ):

            raise EvaluationError(
                "Observation identity mismatch"
            )

        if result.metric_id in seen:

            raise EvaluationError(
                "Duplicate evaluation observation"
            )

        seen.add(result.metric_id)

        labels.append(observation.label)

        predictions.append(
            int(result.is_anomalous)
        )

    if set(labels) != {0, 1}:

        raise EvaluationError(
            "Evaluation requires both behavioral classes"
        )

    return evaluate_predictions(
        labels,
        predictions
    )
