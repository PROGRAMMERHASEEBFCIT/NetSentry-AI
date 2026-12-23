import json

from database.history_manager import get_sessions
from database.history_manager import get_protocols

# Section 1: Calculate percentage changes


def percentage_change(previous, current):

    if previous == 0:

        if current == 0:
            return 0.0

        return None

    return round((current - previous) / previous * 100, 2)


# Section 2: Identify repeated capture filenames


def identify_unique_captures(sessions):

    seen_captures = set()

    unique_sessions = []

    repeated_sessions = []

    for session in sessions:

        capture_file = session["capture_file"]

        if capture_file in seen_captures:

            repeated_sessions.append(session["session_id"])

        else:

            seen_captures.add(capture_file)

            unique_sessions.append(session)

    return unique_sessions, repeated_sessions


# Section 3: Calculate historical statistics


def calculate_statistics(sessions):

    if not sessions:
        return {}

    total_sessions = len(sessions)

    packet_counts = [session["total_packets"] for session in sessions]

    byte_counts = [session["total_bytes"] for session in sessions]

    alert_counts = [session["total_alerts"] for session in sessions]

    return {
        "average_packets": round(sum(packet_counts) / total_sessions, 2),
        "average_bytes": round(sum(byte_counts) / total_sessions, 2),
        "average_alerts": round(sum(alert_counts) / total_sessions, 2),
        "maximum_packets": max(packet_counts),
        "minimum_packets": min(packet_counts),
    }


# Section 4: Compare two monitoring sessions


def compare_sessions(previous, latest):

    return {
        "latest_session": latest["session_id"],
        "previous_session": previous["session_id"],
        "latest_capture": latest["capture_file"],
        "previous_capture": previous["capture_file"],
        "latest_packets": latest["total_packets"],
        "previous_packets": previous["total_packets"],
        "latest_bytes": latest["total_bytes"],
        "previous_bytes": previous["total_bytes"],
        "latest_alerts": latest["total_alerts"],
        "previous_alerts": previous["total_alerts"],
        "packet_change_percentage": percentage_change(
            previous["total_packets"], latest["total_packets"]
        ),
        "traffic_change_percentage": percentage_change(
            previous["total_bytes"], latest["total_bytes"]
        ),
        "alert_change_percentage": percentage_change(
            previous["total_alerts"], latest["total_alerts"]
        ),
        "same_capture_filename": (previous["capture_file"] == latest["capture_file"]),
    }


# Section 5: Verify protocol statistics


def verify_protocol_statistics(session, protocols):

    if not protocols:

        return {"valid": False, "reason": "Protocol statistics unavailable"}

    if any(type(count) is not int or count < 0 for count in protocols.values()):

        return {"valid": False, "reason": "Invalid protocol packet counts"}

    protocol_total = sum(protocols.values())

    expected_total = session["total_packets"]

    if protocol_total != expected_total:

        return {
            "valid": False,
            "reason": "Protocol totals do not match session",
            "protocol_total": protocol_total,
            "expected_total": expected_total,
        }

    return {
        "valid": True,
        "protocol_total": protocol_total,
        "expected_total": expected_total,
    }


# Section 6: Compare protocol labels


def compare_protocols(previous, latest):

    previous_protocols = get_protocols(previous["session_id"])

    latest_protocols = get_protocols(latest["session_id"])

    previous_validation = verify_protocol_statistics(previous, previous_protocols)

    latest_validation = verify_protocol_statistics(latest, latest_protocols)

    validation = {
        "previous_session": previous_validation,
        "latest_session": latest_validation,
    }

    if not (previous_validation["valid"] and latest_validation["valid"]):

        return {}, validation

    all_protocols = sorted(set(previous_protocols) | set(latest_protocols))

    protocol_changes = {}

    for protocol in all_protocols:

        previous_count = previous_protocols.get(protocol, 0)

        latest_count = latest_protocols.get(protocol, 0)

        protocol_changes[protocol] = {
            "previous_packets": previous_count,
            "current_packets": latest_count,
            "difference": latest_count - previous_count,
            "percentage_change": percentage_change(previous_count, latest_count),
        }

    return protocol_changes, validation


# Section 7: Historical limitations


def get_history_limitations():

    return [
        "Statistics describe stored analysis sessions.",
        "Capture filenames are used to identify repeated "
        "analysis records, not cryptographic file identities.",
        "Capture durations are unavailable in the database.",
        "Raw packet counts cannot establish traffic rate changes.",
        "Protocol labels are not equivalent to detector statistics.",
        "Historical ICMP detector statistics are unavailable.",
        "Historical DNS query statistics are unavailable.",
        "Historical detection configurations are unavailable.",
        "Changes in alert counts do not establish changes " "in network security.",
        "Percentage change is undefined when the previous "
        "value is zero and the current value is nonzero.",
        "Session comparisons do not establish long-term trends.",
    ]


# Section 8: Main historical intelligence engine


def analyze_history(limit=10):

    sessions = get_sessions(limit=limit)

    if len(sessions) < 2:

        return {
            "status": "Insufficient historical data",
            "sessions_analyzed": len(sessions),
            "limitations": get_history_limitations(),
        }

    unique_sessions, repeated_sessions = identify_unique_captures(sessions)

    historical_statistics = calculate_statistics(sessions)

    unique_statistics = calculate_statistics(unique_sessions)

    latest = sessions[0]

    previous = sessions[1]

    session_comparison = compare_sessions(previous, latest)

    protocol_changes, protocol_validation = compare_protocols(previous, latest)

    distinct_comparison = None

    if len(unique_sessions) >= 2:

        distinct_comparison = compare_sessions(unique_sessions[1], unique_sessions[0])

    return {
        "status": "Analysis completed",
        "sessions_analyzed": len(sessions),
        "historical_statistics": historical_statistics,
        "capture_analysis": {
            "unique_capture_filenames": len(unique_sessions),
            "repeated_analysis_records": len(repeated_sessions),
            "repeated_session_ids": repeated_sessions,
        },
        "unique_capture_statistics": unique_statistics,
        "session_comparison": session_comparison,
        "distinct_capture_comparison": distinct_comparison,
        "protocol_changes": protocol_changes,
        "protocol_validation": protocol_validation,
        "interpretation": (
            "Comparison of stored analysis runs. "
            "Results may include repeated captures. "
            "Raw counts do not establish traffic rate changes."
        ),
        "limitations": get_history_limitations(),
    }


# Section 9: Application entry point

if __name__ == "__main__":

    print("=" * 55)

    print("NetSentry AI - Historical Intelligence Engine")

    print("=" * 55)

    result = analyze_history()

    print(json.dumps(result, indent=4))
