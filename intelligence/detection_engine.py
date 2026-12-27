"""Explainable rule-based live security detection."""

from core.events import EventSeverity

from core.resource_limits import (
    ResourceLimits,
    DEFAULT_RESOURCE_LIMITS
)

from core.resource_errors import ResourceLimitExceeded

from intelligence.detection_config import DetectionConfig
from intelligence.security_features import SecurityFeatures
from intelligence.security_alert import SecurityAlert


class DetectionEngine:

    def __init__(self, config=None, limits=None):

        if limits is None:
            limits = DEFAULT_RESOURCE_LIMITS

        if not isinstance(limits, ResourceLimits):
            raise TypeError("Invalid resource limits.")

        self.limits = limits

        self.config = (
            config
            if config is not None
            else DetectionConfig()
        )

        if not isinstance(
            self.config,
            DetectionConfig
        ):

            raise TypeError(
                "Invalid detection configuration."
            )

    def _check_alert_capacity(self, alerts):

        observed = len(alerts) + 1

        if observed > self.limits.max_alerts_per_window:

            raise ResourceLimitExceeded(
                "alerts_per_window",
                self.limits.max_alerts_per_window,
                observed
            )

    def evaluate(self, features):

        if not isinstance(
            features,
            SecurityFeatures
        ):

            raise TypeError(
                "Invalid security features."
            )

        alerts = []

        duration = features.metrics.duration_seconds

        rate_window_valid = (
            duration >= self.config.minimum_window_seconds
        )

        # NS-001: High packet rate

        packet_rate = features.metrics.packets_per_second

        if (
            rate_window_valid
            and packet_rate >= self.config.high_packet_rate
        ):

            self._check_alert_capacity(alerts)

            alerts.append(
                SecurityAlert(
                    rule_id="NS-001",
                    title="High packet rate",
                    severity=EventSeverity.LOW,
                    description=(
                        "Observed packet rate exceeded "
                        "the configured threshold. "
                        "Legitimate traffic bursts may "
                        "also trigger this rule."
                    ),
                    observed_value=packet_rate,
                    threshold=self.config.high_packet_rate,
                    unit="packets/sec"
                )
            )

        # NS-002: High bandwidth

        bandwidth = features.bandwidth_mbps

        if (
            rate_window_valid
            and bandwidth >= self.config.high_bandwidth_mbps
        ):

            self._check_alert_capacity(alerts)

            alerts.append(
                SecurityAlert(
                    rule_id="NS-002",
                    title="High bandwidth usage",
                    severity=EventSeverity.LOW,
                    description=(
                        "Observed bandwidth exceeded "
                        "the configured threshold. "
                        "Large downloads and other "
                        "legitimate transfers may "
                        "produce similar activity."
                    ),
                    observed_value=bandwidth,
                    threshold=self.config.high_bandwidth_mbps,
                    unit="Mbps"
                )
            )

        # NS-003: Potential TCP port scanning

        for source, destination, count in (
            features.syn_ports_by_pair
        ):

            if count >= self.config.port_scan_threshold:

                self._check_alert_capacity(alerts)

                alerts.append(
                    SecurityAlert(
                        rule_id="NS-003",
                        title="Potential TCP port scanning",
                        severity=EventSeverity.MEDIUM,
                        description=(
                            "Initial TCP SYN packets "
                            "targeted multiple distinct "
                            "destination ports within "
                            "one measurement window. "
                            "Further investigation is required."
                        ),
                        observed_value=count,
                        threshold=self.config.port_scan_threshold,
                        unit="distinct ports",
                        source=source,
                        destination=destination
                    )
                )

        # NS-004: Excessive ICMP activity

        icmp_rate = features.icmp_packets_per_second

        if (
            rate_window_valid
            and icmp_rate >= self.config.high_icmp_rate
        ):

            self._check_alert_capacity(alerts)

            alerts.append(
                SecurityAlert(
                    rule_id="NS-004",
                    title="Excessive ICMP activity",
                    severity=EventSeverity.LOW,
                    description=(
                        "Observed ICMP activity exceeded "
                        "the configured rate threshold. "
                        "Diagnostic and legitimate control "
                        "traffic may also trigger this rule."
                    ),
                    observed_value=icmp_rate,
                    threshold=self.config.high_icmp_rate,
                    unit="packets/sec"
                )
            )

        # NS-005: Excessive initial TCP SYN activity

        if rate_window_valid:

            for source, count in features.syn_by_source:

                syn_rate = count / duration

                if syn_rate >= self.config.high_syn_rate:

                    self._check_alert_capacity(alerts)

                    alerts.append(
                        SecurityAlert(
                            rule_id="NS-005",
                            title="Excessive TCP SYN activity",
                            severity=EventSeverity.MEDIUM,
                            description=(
                                "A source produced initial "
                                "TCP SYN packets above "
                                "the configured rate threshold. "
                                "Retransmissions and legitimate "
                                "connections may contribute."
                            ),
                            observed_value=syn_rate,
                            threshold=self.config.high_syn_rate,
                            unit="SYN packets/sec",
                            source=source
                        )
                    )

        return tuple(alerts)
