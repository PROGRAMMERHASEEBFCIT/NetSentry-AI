import re

from difflib import get_close_matches

# Section 1: Normalize user questions


def normalize_question(question):

    question = question.lower()

    question = re.sub(r"[^a-z0-9\s]", " ", question)

    return " ".join(question.split())


# Section 2: Correct common spelling mistakes


def correct_spelling(question):

    vocabulary = [
        "captured",
        "capture",
        "packets",
        "packet",
        "percentage",
        "alerts",
        "alert",
        "security",
        "status",
        "queries",
        "query",
        "traffic",
        "total",
        "generated",
        "triggered",
        "domains",
        "domain",
        "threshold",
        "thresholds",
        "detection",
        "configuration",
        "historical",
        "increased",
        "decreased",
        "previous",
        "summary",
        "protocol",
        "protocols",
        "network",
    ]

    corrected_words = []

    for word in question.split():

        if word not in vocabulary and len(word) >= 5:

            matches = get_close_matches(word, vocabulary, n=1, cutoff=0.85)

            if matches:

                word = matches[0]

        corrected_words.append(word)

    return " ".join(corrected_words)


# Section 3: Security assessment


def build_security_assessment(current):

    if any(current.get(key) is None for key in
           ("total_packets", "total_alerts")):

        return "Insufficient evidence to assess network security."


    total_packets = current["total_packets"]

    total_alerts = current["total_alerts"]

    if total_packets == 0:

        return (
            "No packets were captured. "
            "There is insufficient evidence "
            "to assess network security."
        )

    if total_alerts == 0:

        return (
            f"The capture contains {total_packets:,} packets "
            "and no security alerts were generated. "
            "No configured detection thresholds were exceeded. "
            "However, this does not guarantee that "
            "the network is safe."
        )

    return (
        f"The capture contains {total_packets:,} packets "
        f"and {total_alerts} security alerts. "
        "Review the recorded observations in the "
        "Security Center. These alerts do not establish "
        "that an attack occurred."
    )


# Section 4: Explain recorded security alerts


def explain_security_alerts(current):

    if current.get("alerts") is None:

        return "Security alert evidence is unavailable."


    alerts = current.get("alerts", [])

    if not alerts:

        return (
            "No security alerts are recorded "
            "in the current report. "
            "This does not guarantee network safety."
        )

    responses = []

    for alert in alerts:

        alert_type = alert["type"]

        severity = alert["severity"]

        description = alert["description"]

        responses.append(f"{alert_type} ({severity}): " f"{description}")

    return "\n".join(responses) + "\nThese observations are not confirmed attacks."


# Section 5: Explain ICMP traffic


def explain_icmp(current):

    if any(current.get(key) is None for key in
           ("icmp_percentage", "icmp_packets")):

        return "ICMP statistics are unavailable."

    if current.get("total_packets") == 0:

        return "Insufficient capture data to assess ICMP traffic."


    percentage = current["icmp_percentage"]

    packets = current["icmp_packets"]

    configuration = current.get("detection_configuration", {})

    threshold = configuration.get("icmp_threshold")

    response = (
        f"The capture contains {packets} ICMP packets, "
        f"representing {percentage}% of all captured packets."
    )

    if threshold is not None:

        response += f" The recorded ICMP threshold " f"is {threshold}%."

        if percentage > threshold:

            response += " The observed proportion " "exceeds this threshold."

        else:

            response += " The observed proportion " "does not exceed this threshold."

    else:

        response += " The recorded threshold is unavailable."

    response += " ICMP traffic alone does not prove an attack."

    return response


# Section 6: Explain ICMP alerts


def explain_icmp_alert(current):

    if current.get("alerts") is None:

        return "ICMP alert evidence is unavailable."


    for alert in current.get("alerts", []):

        if alert["type"].lower() == "high icmp proportion":

            observed = alert.get("observed_percentage", current.get("icmp_percentage"))

            threshold = alert.get("threshold_percentage")

            if observed is None:
                return "ICMP alert statistics are unavailable."

            response = f"ICMP traffic represents {observed}% " "of captured packets."

            if threshold is not None:

                response += (
                    f" This exceeded the recorded " f"threshold of {threshold}%."
                )

            else:

                response += " The recorded threshold is unavailable."

            response += (
                f" Severity: {alert['severity']}. "
                "This observation does not prove an attack."
            )

            return response

    return "No high ICMP proportion alert " "is present in the current report."


# Section 7: Find the dominant protocol


def get_dominant_protocol(current):

    protocols = current.get("protocol_distribution", {})

    if not protocols or not current.get("total_packets"):

        return "Protocol statistics are unavailable."

    maximum_count = max(protocols.values())

    dominant_protocols = [
        protocol for protocol, count in protocols.items() if count == maximum_count
    ]

    percentage = round(maximum_count / current["total_packets"] * 100, 2)

    names = ", ".join(dominant_protocols)

    return (
        f"Most common protocol label(s): {names}. "
        f"Each accounts for {maximum_count:,} packets "
        f"({percentage}% of the capture)."
    )


# Section 8: Display detection thresholds


def explain_thresholds(current):

    configuration = current.get("detection_configuration", {})

    if not configuration:

        return "Detection thresholds are unavailable " "for this report."

    labels = {
        "icmp_threshold": "ICMP threshold",
        "port_scan_threshold": "Port scan threshold",
        "dns_frequency_threshold": "DNS query frequency",
        "dns_length_threshold": "DNS domain length",
        "dns_label_threshold": "DNS label count",
    }

    units = {
        "icmp_threshold": "%",
        "port_scan_threshold": " unique ports",
        "dns_frequency_threshold": " queries",
        "dns_length_threshold": " characters",
        "dns_label_threshold": " labels",
    }

    lines = ["Recorded detection configuration:"]

    for key, label in labels.items():

        if key in configuration:

            lines.append(f"{label}: " f"{configuration[key]}{units[key]}")

    return "\n".join(lines)


# Section 9: Generate a factual network summary


def build_network_summary(current):

    required = (
        "total_packets",
        "total_bytes",
        "tcp_packets",
        "udp_packets",
        "icmp_packets",
        "icmp_percentage",
        "dns_queries",
        "unique_domains",
        "total_alerts",
        "security_status"
    )

    if any(current.get(key) is None for key in required):

        return "Complete network summary is unavailable."


    return (
        f"Captured packets: {current['total_packets']:,}\n"
        f"Captured traffic: {current['total_bytes']:,} bytes\n"
        f"TCP packets: {current['tcp_packets']:,}\n"
        f"UDP packets: {current['udp_packets']:,}\n"
        f"ICMP packets: {current['icmp_packets']:,}\n"
        f"ICMP percentage: {current['icmp_percentage']}%\n"
        f"DNS queries: {current['dns_queries']:,}\n"
        f"Unique queried domains: {current['unique_domains']}\n"
        f"Security alerts: {current['total_alerts']}\n"
        f"Security status: {current['security_status']}\n\n"
        "These statistics describe the selected capture."
    )


# Section 10: Recognize factual questions


def get_factual_response(question, intelligence):

    question = normalize_question(question)

    question = correct_spelling(question)

    current = intelligence.get("current_network") or {}

    patterns = {
        "total_packets": [
            "how many packets were captured",
            "how many packets",
            "total packets",
            "total packet count",
            "what is the total packet count",
            "how many total packets",
            "number of captured packets",
            "how many packets did we capture",
            "how many packets are there",
        ],
        "tcp_packets": [
            "how many tcp packets",
            "how many tcp packets were captured",
            "tcp packets",
            "total tcp packets",
        ],
        "udp_packets": [
            "how many udp packets",
            "how many udp packets were captured",
            "udp packets",
            "total udp packets",
        ],
        "icmp_packets": [
            "how many icmp packets",
            "how many icmp packets were captured",
            "icmp packets",
            "total icmp packets",
        ],
        "icmp_percentage": [
            "what is the icmp percentage",
            "icmp percentage",
            "percentage of icmp packets",
        ],
        "dns_queries": [
            "how many dns queries",
            "how many dns queries were captured",
            "dns queries",
            "total dns queries",
        ],
        "total_alerts": [
            "how many alerts",
            "how many alerts were generated",
            "total alerts",
            "number of security alerts",
            "how many security alerts",
        ],
        "security_status": [
            "what is the security status",
            "security status",
            "current security status",
        ],
        "unique_domains": [
            "how many unique domains",
            "unique domains",
            "total unique domains",
        ],
        "total_bytes": [
            "total bytes",
            "traffic volume",
            "how much traffic was captured",
        ],
        "port_scan_alerts": [
            "how many port scan alerts",
            "port scan alerts",
            "total port scan alerts",
        ],
        "dns_security_alerts": [
            "how many dns security alerts",
            "dns security alerts",
            "total dns security alerts",
        ],
    }

    # Section 11: Prepare factual responses

    responses = {
        "total_packets": lambda: (
            f"A total of {current['total_packets']:,} " "packets were captured."
        ),
        "tcp_packets": lambda: (f"{current['tcp_packets']:,} TCP packets " "were captured."),
        "udp_packets": lambda: (f"{current['udp_packets']:,} UDP packets " "were captured."),
        "icmp_packets": lambda: (f"{current['icmp_packets']:,} ICMP packets " "were captured."),
        "icmp_percentage": lambda: (
            f"ICMP traffic represents "
            f"{current['icmp_percentage']}% "
            "of all captured packets."
        ),
        "dns_queries": lambda: (f"{current['dns_queries']:,} DNS queries " "were captured."),
        "total_alerts": lambda: (f"Total security alerts: " f"{current['total_alerts']}."),
        "security_status": lambda: (f"Security status: " f"{current['security_status']}."),
        "unique_domains": lambda: (
            f"{current['unique_domains']} unique " "queried domains were observed."
        ),
        "total_bytes": lambda: (
            f"Total captured traffic: " f"{current['total_bytes']:,} bytes."
        ),
        "port_scan_alerts": lambda: (f"Port scan alerts: " f"{current['port_scan_alerts']}."),
        "dns_security_alerts": lambda: (
            f"DNS security alerts: " f"{current['dns_security_alerts']}."
        ),
    }

    # Section 12: Match factual questions

    for intent, questions in patterns.items():

        if question in questions:

            if current.get(intent) is None:
                return "Requested network statistics are unavailable."

            return responses[intent]()

    # Section 13: Security assessment questions

    security_questions = [
        "is my network safe",
        "is my network secure",
        "is my network under attack",
        "am i under attack",
        "is there suspicious activity",
        "is there any suspicious activity",
        "assess my network security",
        "analyze my network security",
    ]

    if question in security_questions:

        return build_security_assessment(current)

    # Section 14: Security alert questions

    alert_questions = [
        "explain the alerts",
        "explain security alerts",
        "what alerts were generated",
        "what attacks were detected",
        "show security alerts",
        "list security alerts",
    ]

    if question in alert_questions:

        return explain_security_alerts(current)

    # Section 15: Historical ICMP questions

    historical_words = {
        "increased",
        "decreased",
        "previous",
        "historical",
        "history",
        "change",
        "changed",
        "increase",
        "decrease",
        "trend",
    }

    question_words = set(question.split())

    if "icmp" in question_words and question_words.intersection(historical_words):

        return (
            "Comparable historical ICMP detector "
            "statistics are not available. "
            "An increase or decrease in total ICMP "
            "traffic cannot be established reliably "
            "from the current context."
        )

    # Section 16: ICMP explanation questions

    icmp_questions = [
        "explain icmp traffic",
        "analyze icmp traffic",
        "is icmp traffic high",
        "why is icmp traffic high",
    ]

    if question in icmp_questions:

        return explain_icmp(current)

    icmp_alert_questions = [
        "why was the icmp alert generated",
        "why was the icmp alert triggered",
        "explain the icmp alert",
    ]

    if question in icmp_alert_questions:

        return explain_icmp_alert(current)

    # Section 17: Protocol questions

    protocol_questions = [
        "what is the most common protocol",
        "most common protocol",
        "dominant protocol",
        "which protocol has the most packets",
        "which protocol is most used",
    ]

    if question in protocol_questions:

        return get_dominant_protocol(current)

    # Section 18: Configuration questions

    threshold_questions = [
        "what are the detection thresholds",
        "show detection thresholds",
        "detection thresholds",
        "show detection configuration",
        "what are the security thresholds",
    ]

    if question in threshold_questions:

        return explain_thresholds(current)

    # Section 19: Network summary questions

    summary_questions = [
        "summarize my network",
        "summarize the network",
        "network summary",
        "give me a network summary",
        "summarize the capture",
    ]

    if question in summary_questions:

        return build_network_summary(current)

    # Section 20: Forward unsupported questions to AI

    return None
