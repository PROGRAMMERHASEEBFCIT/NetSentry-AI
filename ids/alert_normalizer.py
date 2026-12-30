"""Transform Suricata alerts into structured IDS evidence."""

from ids.eve_reader import EveRecord

from ids.alert_model import IDSAlert

from ids.severity_normalizer import normalize_severity

from ids.timestamp_normalizer import normalize_timestamp

from ids.alert_validators import (
    AlertValidationError,
    normalize_ip,
    normalize_port,
    normalize_flow_id,
    normalize_integer,
    normalize_text
)


class AlertNormalizer:
    """Validate and normalize individual Suricata alerts."""

    def normalize(self, record, evidence_id):

        if not isinstance(record, EveRecord):

            raise TypeError(
                "Expected EveRecord"
            )

        evidence_id = normalize_text(
            evidence_id,
            "evidence_id",
            max_length=256,
            required=True
        )

        line_number = normalize_integer(
            record.line_number,
            "line_number",
            minimum=1,
            required=True
        )

        event = record.event

        if not isinstance(event, dict):

            raise AlertValidationError(
                "Event must be an object"
            )

        if event.get("event_type") != "alert":

            raise AlertValidationError(
                "Event is not a security alert"
            )

        alert = event.get("alert")

        if not isinstance(alert, dict):

            raise AlertValidationError(
                "Missing or invalid alert object"
            )

        original_severity = normalize_integer(
            alert.get("severity"),
            "severity",
            maximum=2**32 - 1
        )

        protocol = normalize_text(
            event.get("proto"),
            "protocol",
            max_length=32
        )

        if protocol is not None:

            protocol = protocol.upper()

        application_protocol = normalize_text(
            event.get("app_proto"),
            "application_protocol",
            max_length=64
        )

        if application_protocol is not None:

            application_protocol = (
                application_protocol.lower()
            )

        return IDSAlert(

            engine="suricata",

            signature_id=normalize_integer(
                alert.get("signature_id"),
                "signature_id",
                minimum=1,
                maximum=2**32 - 1,
                required=True
            ),

            signature_revision=normalize_integer(
                alert.get("rev"),
                "signature_revision",
                maximum=2**32 - 1
            ),

            signature=normalize_text(
                alert.get("signature"),
                "signature",
                max_length=2048,
                required=True
            ),

            category=normalize_text(
                alert.get("category"),
                "category",
                max_length=512
            ),

            severity=normalize_severity(
                original_severity
            ),

            original_severity=original_severity,

            timestamp=normalize_timestamp(
                event.get("timestamp")
            ),

            source_ip=normalize_ip(
                event.get("src_ip")
            ),

            destination_ip=normalize_ip(
                event.get("dest_ip")
            ),

            source_port=normalize_port(
                event.get("src_port")
            ),

            destination_port=normalize_port(
                event.get("dest_port")
            ),

            protocol=protocol,

            application_protocol=application_protocol,

            flow_id=normalize_flow_id(
                event.get("flow_id")
            ),

            packet_number=normalize_integer(
                event.get("pcap_cnt"),
                "packet_number",
                minimum=1
            ),

            action=normalize_text(
                alert.get("action"),
                "action",
                max_length=64
            ),

            evidence_id=evidence_id,

            line_number=line_number
        )
