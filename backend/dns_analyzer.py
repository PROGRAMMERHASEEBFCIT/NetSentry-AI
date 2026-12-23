import subprocess
import json

from collections import Counter
from backend.capture_path import resolve_capture_path

# Section 1: DNS analysis function


def analyze_dns(capture_path=None):

    capture_path = resolve_capture_path(capture_path)

    # Section 2: Build TShark command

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
        "-e",
        "dns.qry.type",
    ]

    # Section 3: Execute TShark

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    # Section 4: Initialize counters

    total_queries = 0

    domain_counts = Counter()

    query_type_counts = Counter()

    # Section 5: Process DNS queries

    for line in result.stdout.splitlines():

        fields = line.split("\t")

        if len(fields) != 2:

            continue

        domain = fields[0].strip().lower().rstrip(".")

        query_type = fields[1].strip()

        if not domain:

            continue

        total_queries += 1

        domain_counts[domain] += 1

        if query_type:

            query_type_counts[query_type] += 1

    # Section 6: Generate DNS report

    return {
        "total_queries": total_queries,
        "unique_domains": len(domain_counts),
        "domain_counts": dict(domain_counts),
        "query_type_counts": dict(query_type_counts),
    }


# Section 7: Independent testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - DNS Analyzer")

    print("=" * 50)

    try:

        path = input("Enter capture path (Enter for default): ").strip()

        report = analyze_dns(path or None)

        print(json.dumps(report, indent=4))

    except Exception as error:

        print("DNS Analysis Error:", error)

        raise SystemExit(1)
