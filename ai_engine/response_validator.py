import re

# Section 1: Normalize AI responses


def normalize_response(response):

    return " ".join(response.lower().split())


# Section 2: Check response completeness


def validate_completeness(result):

    issues = []

    if not result.get("completed", False):

        issues.append("AI generation did not complete.")

    if result.get("completion_reason") == "length":

        issues.append("AI response reached its generation limit.")

    response = result.get("response", "")

    if not isinstance(response, str) or not response.strip():

        issues.append("AI response is empty or invalid.")

    return issues


# Section 3: Detect unsupported security assurances


def validate_security_claims(response):

    issues = []

    unsafe_patterns = [
        r"\bnetwork is completely safe\b",
        r"\bnetwork is fully secure\b",
        r"\bnetwork is completely secure\b",
        r"\bno security risks exist\b",
        r"\bguaranteed to be safe\b",
        r"\bno possibility of an attack\b",
        r"\bnetwork is 100% secure\b",
        r"\bno threats exist\b",
    ]

    for pattern in unsafe_patterns:

        if re.search(pattern, response):

            issues.append("Potentially unsupported security assurance.")

            break

    return issues


# Section 4: Detect unsupported attack conclusions


def validate_attack_claims(response):

    issues = []

    attack_patterns = [
        r"\bconfirmed attack\b",
        r"\battack has been confirmed\b",
        r"\bnetwork has been compromised\b",
        r"\battacker has gained access\b",
        r"\bmalware infection confirmed\b",
        r"\bdata breach confirmed\b",
        r"\bconfirmed ddos attack\b",
    ]

    for pattern in attack_patterns:

        if re.search(pattern, response):

            issues.append("Potentially unsupported attack conclusion.")

            break

    return issues


# Section 5: Validate historical ICMP claims


def validate_historical_claims(response):

    issues = []

    historical_patterns = [
        r"\b(?:icmpv6|icmpv4|icmp)\b[^.!?\n]{0,80}\b(increased|decreased|doubled|tripled)\b",
        r"\b(increased|decreased|doubled|tripled)\b[^.!?\n]{0,80}\b(?:icmpv6|icmpv4|icmp)\b",
    ]

    for pattern in historical_patterns:

        if re.search(pattern, response):

            issues.append(
                "Historical ICMP comparison requires "
                "unavailable detector-level evidence."
            )

            break

    return issues


# Section 6: Validate selected numerical claims


def validate_numerical_claims(response, intelligence):

    issues = []

    current = intelligence["current_network"]

    # Remove commas from formatted numbers

    response = re.sub(r"(?<=\d),(?=\d)", "", response)

    checks = [
        (r"\btotal(?: of)?\s+(\d+)\s+packets\b", "total_packets"),
        (r"\b(\d+)\s+tcp packets\b", "tcp_packets"),
        (r"\b(\d+)\s+udp packets\b", "udp_packets"),
        (r"\b(\d+)\s+icmp packets\b", "icmp_packets"),
        (r"\b(\d+)\s+dns queries\b", "dns_queries"),
        (r"\b(\d+)\s+security alerts\b", "total_alerts"),
        (r"\b(\d+)\s+unique domains\b", "unique_domains"),
    ]

    for pattern, key in checks:

        if key not in current:

            continue

        expected_value = current[key]

        matches = re.findall(pattern, response)

        for match in matches:

            observed_value = int(match)

            if observed_value != expected_value:

                issues.append(
                    f"Potential numerical mismatch for {key}: "
                    f"AI stated {observed_value}, "
                    f"current report contains {expected_value}."
                )

    return issues


# Section 7: Main validation engine


def validate_response(result, intelligence):

    issues = validate_completeness(result)

    response = result.get("response", "")

    if isinstance(response, str) and response.strip():

        normalized = normalize_response(response)

        issues.extend(validate_security_claims(normalized))

        issues.extend(validate_attack_claims(normalized))

        issues.extend(validate_historical_claims(normalized))

        issues.extend(validate_numerical_claims(normalized, intelligence))

    return {"valid": len(issues) == 0, "total_issues": len(issues), "issues": issues}


# Section 8: Generate a factual fallback response


def build_safe_fallback(intelligence):

    current = intelligence["current_network"]

    return (
        "The generated AI response could not pass "
        "our evidence validation checks.\n\n"
        "Verified current capture information:\n"
        f"Captured packets: {current['total_packets']:,}\n"
        f"ICMP percentage: {current['icmp_percentage']}%\n"
        f"DNS queries: {current['dns_queries']:,}\n"
        f"Security alerts: {current['total_alerts']}\n"
        f"Security status: {current['security_status']}\n\n"
        "These observations describe the captured session "
        "and do not establish whether the entire network "
        "is safe or compromised."
    )
