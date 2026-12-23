import re

# Section 1: Normalize user questions


def normalize_question(question):

    question = question.lower().strip()

    question = re.sub(r"[?!,]", "", question)

    return " ".join(question.split())


# Section 2: Format percentage changes


def describe_change(value):

    if value is None:

        return "Percentage change is undefined " "because the previous value was zero."

    if value > 0:

        return f"Increased by {value:.2f}%."

    if value < 0:

        return f"Decreased by {abs(value):.2f}%."

    return "No percentage change."


# Section 3: Compare monitoring sessions


def explain_session_comparison(history):

    comparison = history.get("session_comparison")

    if not comparison:

        return "Comparable historical sessions are unavailable."

    response = [
        "Comparison of stored monitoring sessions:",
        f"Previous session: {comparison['previous_session']}",
        f"Latest session: {comparison['latest_session']}",
        "",
        "Packet counts:",
        f"{comparison['previous_packets']:,} -> " f"{comparison['latest_packets']:,}",
        describe_change(comparison["packet_change_percentage"]),
        "",
        "Captured traffic volume:",
        f"{comparison['previous_bytes']:,} -> " f"{comparison['latest_bytes']:,} bytes",
        describe_change(comparison["traffic_change_percentage"]),
        "",
        "Security alerts:",
        f"{comparison['previous_alerts']} -> " f"{comparison['latest_alerts']}",
        "",
        "Capture durations are unavailable. "
        "These comparisons do not establish traffic "
        "rate changes or long-term trends.",
    ]

    if comparison.get("same_capture_filename"):

        response.append("Warning: Both sessions refer to " "the same capture filename.")

    return "\n".join(response)


# Section 4: Compare historical protocol labels


def explain_protocol_change(protocol, history):

    changes = history.get("protocol_changes", {})

    comparison = history.get("session_comparison", {})

    if not changes:

        return "Comparable protocol statistics " "are unavailable."

    protocol_data = changes.get(protocol)

    if protocol_data is None:

        return (
            f"No stored comparison is available " f"for the protocol label {protocol}."
        )

    response = [
        f"Historical protocol-label comparison: {protocol}",
        f"Previous session: " f"{comparison.get('previous_session')}",
        f"Latest session: " f"{comparison.get('latest_session')}",
        f"Previous packet count: " f"{protocol_data['previous_packets']:,}",
        f"Latest packet count: " f"{protocol_data['current_packets']:,}",
        describe_change(protocol_data["percentage_change"]),
        "",
        "These are stored protocol-label counts, "
        "not detector-level statistics or traffic rates.",
    ]

    if comparison.get("same_capture_filename"):

        response.append("Both sessions refer to the same " "capture filename.")

    return "\n".join(response)


# Section 5: Historical factual intelligence


def get_historical_response(question, intelligence):

    question = normalize_question(question)

    history = intelligence.get("historical_network", {})

    statistics = history.get("historical_statistics", {})

    unique_statistics = history.get("unique_capture_statistics", {})

    capture_analysis = history.get("capture_analysis", {})

    comparison = history.get("session_comparison", {})

    # Historical session count

    if question in [
        "how many historical sessions are stored",
        "how many historical sessions",
        "how many monitoring sessions are recorded",
    ]:

        count = history.get("sessions_analyzed", 0)

        return (
            f"The historical analysis includes " f"{count} stored monitoring sessions."
        )

    # Unique capture filenames

    if question in [
        "how many unique captures are there",
        "how many unique captures",
        "how many unique capture filenames",
    ]:

        count = capture_analysis.get("unique_capture_filenames")

        if count is None:

            return "Unique capture statistics are unavailable."

        return (
            f"There are {count} unique capture filenames "
            "within the analyzed historical records."
        )

    # Repeated analysis records

    if question in [
        "how many repeated captures are there",
        "how many repeated captures",
        "how many duplicate captures",
    ]:

        count = capture_analysis.get("repeated_analysis_records")

        if count is None:

            return "Repeated capture statistics are unavailable."

        return (
            f"There are {count} repeated analysis records, "
            "identified using capture filenames."
        )

    # Average packet count

    if question in [
        "what is the average packet count",
        "average historical packet count",
        "what is the historical average packet count",
    ]:

        average = statistics.get("average_packets")

        if average is None:

            return "Historical averages are unavailable."

        return (
            f"The average packet count across "
            f"stored analysis records is {average:,.2f}."
        )

    # Unique capture average

    if question in [
        "what is the unique capture average",
        "average packets per unique capture",
    ]:

        average = unique_statistics.get("average_packets")

        if average is None:

            return "Unique capture averages are unavailable."

        return (
            f"The average packet count per unique "
            f"capture filename is {average:,.2f}."
        )

    # Session comparison

    if question in [
        "compare the last two sessions",
        "compare previous and latest sessions",
        "show historical comparison",
        "compare monitoring sessions",
    ]:

        return explain_session_comparison(history)

    # Traffic volume comparison

    if question in [
        "has traffic volume increased",
        "has traffic volume decreased",
        "compare historical traffic volume",
    ]:

        if not comparison:

            return "Historical comparison is unavailable."

        return (
            "Captured traffic volume:\n"
            f"{comparison['previous_bytes']:,} -> "
            f"{comparison['latest_bytes']:,} bytes.\n"
            + describe_change(comparison["traffic_change_percentage"])
            + "\nThis compares stored session totals, "
            "not traffic rates."
        )

    # Traffic rate limitations

    if question in [
        "has the packet rate increased",
        "has the traffic rate increased",
        "compare packet rates",
        "compare traffic rates",
    ]:

        return (
            "Historical traffic rates cannot be compared "
            "reliably because capture durations are "
            "unavailable in the database."
        )

    # Explicit protocol-label comparisons

    match = re.fullmatch(r"compare (.+?) protocol counts", question)

    if match:

        requested_protocol = match.group(1)

        protocols = history.get("protocol_changes", {})

        for protocol in protocols:

            if protocol.lower() == requested_protocol:

                return explain_protocol_change(protocol, history)

        return (
            "Comparable statistics for the requested " "protocol label are unavailable."
        )

    # Unsupported question

    return None
