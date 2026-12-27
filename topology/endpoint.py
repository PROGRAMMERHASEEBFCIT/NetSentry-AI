"""Immutable network endpoint observations."""

from dataclasses import dataclass
from ipaddress import ip_address


def normalize_endpoint(address):

    if not isinstance(address, str):
        raise TypeError("Endpoint address must be a string.")

    if not address or "%" in address:
        raise ValueError("Invalid endpoint address.")

    return str(ip_address(address))


def validate_counter(name, value):

    if type(value) is not int or value < 0:

        raise ValueError(
            f"{name} must be a non-negative integer."
        )


@dataclass(frozen=True, slots=True)
class NetworkEndpoint:

    address: str

    sent_packets: int = 0
    received_packets: int = 0

    sent_bytes: int = 0
    received_bytes: int = 0

    def __post_init__(self):

        normalized = normalize_endpoint(self.address)

        object.__setattr__(
            self,
            "address",
            normalized
        )

        for name in (
            "sent_packets",
            "received_packets",
            "sent_bytes",
            "received_bytes"
        ):

            validate_counter(
                name,
                getattr(self, name)
            )

        if self.sent_packets == 0 and self.sent_bytes:

            raise ValueError(
                "Sent bytes require sent packets."
            )

        if self.received_packets == 0 and self.received_bytes:

            raise ValueError(
                "Received bytes require received packets."
            )

        if self.total_packets == 0:

            raise ValueError(
                "Endpoint requires an observation."
            )

    @property
    def ip_version(self):

        return ip_address(self.address).version

    @property
    def address_scope(self):

        address = ip_address(self.address)

        if address.is_unspecified:
            return "unspecified"

        if address.is_loopback:
            return "loopback"

        if address.is_multicast:
            return "multicast"

        if address.is_link_local:
            return "link_local"

        if address.is_reserved:
            return "reserved"

        if address.is_private:
            return "private"

        if address.is_global:
            return "global"

        return "other"

    @property
    def total_packets(self):

        return (
            self.sent_packets
            + self.received_packets
        )

    @property
    def total_bytes(self):

        return (
            self.sent_bytes
            + self.received_bytes
        )

    def to_dict(self):

        return {
            "address": self.address,
            "ip_version": self.ip_version,
            "address_scope": self.address_scope,
            "sent_packets": self.sent_packets,
            "received_packets": self.received_packets,
            "sent_bytes": self.sent_bytes,
            "received_bytes": self.received_bytes,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes
        }
