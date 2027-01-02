"""Deterministic extraction of network behavioral features."""

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile
)

from ml_engine.feature_model import NetworkFeature

from ml_engine.feature_validator import (
    FeatureValidationError,
    validate_feature,
    validate_integer,
    validate_number
)


class FeatureExtractor:

    def __init__(self, config=None):

        self.config = (
            FeatureConfig()
            if config is None
            else config
        )

        if not isinstance(self.config, FeatureConfig):

            raise FeatureValidationError(
                "Invalid feature configuration."
            )

    def extract(
        self,
        *,
        metric_id,
        run_id,
        window_start,
        window_end,
        duration_seconds,
        packet_count,
        byte_count,
        topology=None
    ):

        validate_integer(packet_count, "packet_count")

        validate_integer(byte_count, "byte_count")

        validate_number(
            duration_seconds,
            "duration_seconds"
        )

        if duration_seconds < self.config.minimum_window_seconds:

            raise FeatureValidationError(
                "Measurement window is too short."
            )

        if packet_count == 0 and byte_count != 0:

            raise FeatureValidationError(
                "Empty traffic cannot contain bytes."
            )

        values = (
            packet_count / duration_seconds,
            byte_count / duration_seconds,
            byte_count / packet_count
            if packet_count else 0.0
        )

        if self.config.profile == FeatureProfile.EXTENDED:

            values += self.extract_topology(
                topology,
                duration_seconds,
                packet_count,
                byte_count
            )

        feature = NetworkFeature(
            metric_id=metric_id,
            run_id=run_id,
            window_start=window_start,
            window_end=window_end,
            duration_seconds=float(duration_seconds),
            packet_count=packet_count,
            byte_count=byte_count,
            profile=self.config.profile,
            values=tuple(float(value) for value in values)
        )

        return validate_feature(
            feature,
            self.config
        )

    @staticmethod
    def extract_topology(
        topology,
        duration,
        packets,
        bytes_count
    ):

        if not isinstance(topology, dict):

            raise FeatureValidationError(
                "Extended profile requires topology data."
            )

        required = (
            "endpoint_count",
            "connection_count",
            "mapped_packets",
            "mapped_bytes"
        )

        for name in required:

            if name not in topology:

                raise FeatureValidationError(
                    f"Missing topology field: {name}"
                )

            validate_integer(topology[name], name)

        endpoints = topology["endpoint_count"]

        connections = topology["connection_count"]

        mapped_packets = topology["mapped_packets"]

        mapped_bytes = topology["mapped_bytes"]

        if mapped_packets > packets:

            raise FeatureValidationError(
                "Mapped packets exceed total packets."
            )

        if mapped_bytes > bytes_count:

            raise FeatureValidationError(
                "Mapped bytes exceed total bytes."
            )

        if mapped_packets == 0 and (
            endpoints or connections or mapped_bytes
        ):

            raise FeatureValidationError(
                "Topology activity requires mapped packets."
            )

        if connections > mapped_packets:

            raise FeatureValidationError(
                "Connections exceed mapped packets."
            )

        if endpoints > mapped_packets * 2:

            raise FeatureValidationError(
                "Endpoints exceed possible mapped endpoints."
            )

        return (
            endpoints,
            connections,
            endpoints / duration,
            connections / duration,
            mapped_packets / packets if packets else 0.0,
            mapped_bytes / bytes_count if bytes_count else 0.0
        )
