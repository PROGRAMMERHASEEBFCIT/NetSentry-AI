import subprocess
import json

# Section 1: Discover network interfaces


def get_network_interfaces():

    command = ["ip", "-j", "address", "show"]

    result = subprocess.run(command, capture_output=True, text=True, timeout=10)

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    # Section 2: Parse interface information

    raw_interfaces = json.loads(result.stdout)

    interfaces = []

    for interface in raw_interfaces:

        ipv4_addresses = []

        ipv6_addresses = []

        # Extract IP addresses

        for address in interface.get("addr_info", []):

            if address["family"] == "inet":

                ipv4_addresses.append(address["local"])

            elif address["family"] == "inet6":

                ipv6_addresses.append(address["local"])

        # Store structured interface information

        interfaces.append(
            {
                "name": interface["ifname"],
                "state": interface.get("operstate", "UNKNOWN"),
                "ipv4_addresses": ipv4_addresses,
                "ipv6_addresses": ipv6_addresses,
            }
        )

    return interfaces


# Section 3: Discover active interfaces


def get_interface_addresses(interface_name):

    for interface in get_network_interfaces():

        if interface["name"] == interface_name:

            return (
                interface["ipv4_addresses"]
                + interface["ipv6_addresses"]
            )

    raise ValueError(
        f"Network interface not found: {interface_name}"
    )


def get_active_interfaces():

    interfaces = get_network_interfaces()

    active_interfaces = []

    for interface in interfaces:

        if interface["state"] == "UP":

            active_interfaces.append(interface)

    return active_interfaces


# Section 4: Discover capture interfaces


def get_capture_interfaces():

    result = subprocess.run(
        ["dumpcap", "-D"], capture_output=True, text=True, timeout=10
    )

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    return result.stdout.strip()


# Section 5: Independent testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Interface Manager")

    print("=" * 50)

    try:

        print("\nALL NETWORK INTERFACES\n")

        for interface in get_network_interfaces():

            print(interface["name"], "| State:", interface["state"])

        print("\nACTIVE NETWORK INTERFACES\n")

        for interface in get_active_interfaces():

            print(interface["name"])

        print("\nAVAILABLE CAPTURE INTERFACES\n")

        print(get_capture_interfaces())

    except Exception as error:

        print("Interface Discovery Error:", error)

        raise SystemExit(1)
