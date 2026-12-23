import subprocess
import json

from collections import Counter

from backend.capture_path import resolve_capture_path

from backend.config_manager import load_settings

# Section 1: DNS security detection engine


def detect_dns(capture_path=None, settings=None):

    capture_path = resolve_capture_path(capture_path)

    # Section 2: Load configurable thresholds

    if settings is None:

        settings = load_settings()

    frequency_threshold = settings["dns_frequency_threshold"]

    length_threshold = settings["dns_length_threshold"]

    label_threshold = settings["dns_label_threshold"]

    # Section 3: Extract DNS queries

    command = [
        "tshark",
        "-r",
        str(capture_path),
        "-Y",
        "dns.flags.response == 0",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-e",
        "dns.qry.name",
    ]

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(f"DNS security analysis failed:\n{result.stderr}")

    # Section 4: Initialize DNS statistics

    domain_counts = Counter()

    alerts = []

    # Section 5: Analyze captured DNS queries

    for line in result.stdout.splitlines():

        domain = line.strip().lower().rstrip(".")

        if not domain:

            continue

        domain_counts[domain] += 1

    total_queries = sum(domain_counts.values())

    unique_domains = len(domain_counts)

    # Section 6: Evaluate individual domains

    for domain, count in domain_counts.items():

        domain_length = len(domain)

        label_count = len(domain.split("."))

        # Rule 1: High DNS query frequency

        if count >= frequency_threshold:

            alerts.append(
                {
                    "type": "High DNS Query Frequency",
                    "severity": "Informational",
                    "description": (
                        f"The domain {domain} was queried "
                        f"{count} times, meeting or exceeding "
                        f"the configured threshold of "
                        f"{frequency_threshold} queries."
                    ),
                    "domain": domain,
                    "observed_queries": count,
                    "threshold": frequency_threshold,
                }
            )

        # Rule 2: Unusually long domain name

        if domain_length > length_threshold:

            alerts.append(
                {
                    "type": "Unusually Long Domain",
                    "severity": "Low",
                    "description": (
                        f"The domain {domain} contains "
                        f"{domain_length} characters, "
                        f"exceeding the configured threshold "
                        f"of {length_threshold} characters."
                    ),
                    "domain": domain,
                    "observed_length": domain_length,
                    "threshold": length_threshold,
                }
            )

        # Rule 3: Unusual DNS label count

        if label_count > label_threshold:

            alerts.append(
                {
                    "type": "High DNS Label Count",
                    "severity": "Informational",
                    "description": (
                        f"The domain {domain} contains "
                        f"{label_count} labels, exceeding "
                        f"the configured threshold of "
                        f"{label_threshold} labels."
                    ),
                    "domain": domain,
                    "observed_labels": label_count,
                    "threshold": label_threshold,
                }
            )

    # Section 7: Determine security status

    if total_queries == 0:

        status = "No DNS queries observed"

    elif alerts:

        status = "Review recommended"

    else:

        status = "No thresholds exceeded"

    # Section 8: Return structured detection report

    return {
        "detector": "DNS Security Detector",
        "total_queries": total_queries,
        "unique_domains": unique_domains,
        "domain_counts": dict(domain_counts),
        "thresholds": {
            "query_frequency": frequency_threshold,
            "domain_length": length_threshold,
            "label_count": label_threshold,
        },
        "status": status,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


# Section 9: Independent detector testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - DNS Security Detection Engine")

    print("=" * 50)

    selected_path = input(
        "\nEnter capture file path " "(press Enter for sample capture): "
    ).strip()

    report = detect_dns(selected_path or None)

    print(json.dumps(report, indent=4))
