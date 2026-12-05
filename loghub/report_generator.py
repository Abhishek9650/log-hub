
# --------------------------------------------------
# 1. Generate recommendations
# --------------------------------------------------

def get_recommendation(anomaly):

    reasons = " ".join(
        anomaly.get("reasons", [])
    ).lower()

    message = str(
        anomaly.get("message", "")
    ).lower()

    level = str(
        anomaly.get("level", "")
    ).lower()

    security_indicators = anomaly.get(
        "security_indicators", []
    )

    if "sql injection" in message:
        return (
            "Inspect the request, review input validation, "
            "and check for possible SQL injection attempts."
        )

    if "failed login" in message or "authentication failed" in message:
        return (
            "Check authentication logs and verify whether "
            "the login attempt was legitimate."
        )

    if "unauthorized" in message:
        return (
            "Verify the user's permissions and review "
            "the access attempt."
        )

    if security_indicators or anomaly.get("has_security_signal"):
        return (
            "Review the suspicious request or activity, "
            "inspect related logs, and verify whether "
            "the activity was authorized."
        )

    if "repeated error" in reasons:
        return (
            "Inspect the repeated error messages and check "
            "the affected service or dependency."
        )

    if "high error frequency" in reasons:
        return (
            "Check service health, recent deployments, "
            "and dependent systems for a sudden increase in errors."
        )

    if "critical" in level:
        return (
            "Investigate this critical event immediately "
            "and check related logs for impact."
        )

    if "error" in level:
        return (
            "Inspect the error details and nearby logs "
            "to identify the underlying cause."
        )

    # LLM-specific recommendation
    llm_analysis = anomaly.get("llm_analysis", {})

    if isinstance(llm_analysis, dict):
        steps = llm_analysis.get("investigation_steps", [])

        if steps:
            return "LLM investigation suggests: " + " ".join(steps)

    return (
        "Review the log entry and surrounding events "
        "to determine whether action is required."
    )


# --------------------------------------------------
# 2. Generate unified report
# --------------------------------------------------

def generate_unified_report(
    rule_report,
    ml_result,
    llm_results=None,
    llm_candidates=None,
    security_findings=None
):

    if llm_results is None:
        llm_results = {}

    if llm_candidates is None:
        llm_candidates = []

    if security_findings is None:
        security_findings = []

    # ----------------------------------------------
    # Copy rule-based findings
    # ----------------------------------------------

    unified_report = {
        anomaly_key: {
            **details,
            "reasons": details.get("reasons", []).copy(),
            "sources": ["RULE"]
        }
        for anomaly_key, details in rule_report.items()
    }

    # ----------------------------------------------
    # Merge ML findings
    # ----------------------------------------------

    if ml_result.get("status") == "success":

        for anomaly in ml_result.get("anomalies", []):

            line_number = anomaly.get("line_number")
            source_file = anomaly.get("source_file", "unknown")

            anomaly_key = f"{source_file}:{line_number}"

            ml_reason = (
                "Unusual log pattern detected by Isolation Forest"
            )

            if anomaly_key in unified_report:

                details = unified_report[anomaly_key]

                if "ML" not in details["sources"]:
                    details["sources"].append("ML")

                if ml_reason not in details["reasons"]:
                    details["reasons"].append(ml_reason)

            else:

                unified_report[anomaly_key] = {
                    "source_file": source_file,
                    "line_number": line_number,
                    "timestamp": anomaly.get("timestamp"),
                    "level": anomaly.get("level", "UNKNOWN"),
                    "message": anomaly.get("message", ""),
                    "reasons": [ml_reason],
                    "sources": ["ML"]
                }

            details = unified_report[anomaly_key]

            details["ml_score"] = anomaly.get("anomaly_score")

            if anomaly.get("has_security_signal"):
                details["has_security_signal"] = True

            if anomaly.get("security_indicators"):
                details["security_indicators"] = (
                    anomaly["security_indicators"]
                )

            if anomaly.get("feature_details"):
                details["feature_details"] = (
                    anomaly["feature_details"]
                )

            if anomaly.get("reason"):
                details["ml_reason"] = anomaly["reason"]

    # ----------------------------------------------
    # Merge security findings
    # ----------------------------------------------

    for finding in security_findings:

        source_file = finding.get("source_file", "unknown")
        line_number = finding.get("line_number")

        anomaly_key = f"{source_file}:{line_number}"

        if anomaly_key in unified_report:

            details = unified_report[anomaly_key]

            if "SECURITY" not in details["sources"]:
                details["sources"].append("SECURITY")

        else:

            unified_report[anomaly_key] = {
                "source_file": source_file,
                "line_number": line_number,
                "timestamp": finding.get("timestamp"),
                "level": finding.get("level", "WARNING"),
                "message": finding.get("message", ""),
                "reasons": [],
                "sources": ["SECURITY"]
            }

            details = unified_report[anomaly_key]

        details["has_security_signal"] = True

        indicators = finding.get("security_indicators", [])

        if indicators:
            details["security_indicators"] = indicators

        finding_reason = finding.get("reason")

        if finding_reason and finding_reason not in details["reasons"]:
            details["reasons"].append(finding_reason)

    # ----------------------------------------------
    # Build candidate lookup
    # ----------------------------------------------

    candidate_lookup = {
        candidate["anomaly_key"]: candidate
        for candidate in llm_candidates
    }

    # ----------------------------------------------
    # Merge LLM findings
    # ----------------------------------------------

    for anomaly_key, analysis in llm_results.items():

        # If the finding already exists, merge LLM analysis.
        if anomaly_key in unified_report:

            details = unified_report[anomaly_key]

            if "LLM" not in details["sources"]:
                details["sources"].append("LLM")

        # Otherwise, create a new LLM-only finding.
        else:

            candidate = candidate_lookup.get(anomaly_key, {})
            log = candidate.get("log", {})

            unified_report[anomaly_key] = {
                "source_file": log.get("source_file", "unknown"),
                "line_number": log.get("line_number"),
                "timestamp": log.get("timestamp"),
                "level": log.get("level", "UNKNOWN"),
                "message": log.get("message", ""),
                "reasons": [
                    "Complex log investigated by LLM fallback"
                ],
                "sources": ["LLM"]
            }

            details = unified_report[anomaly_key]

        details["llm_analysis"] = analysis

    # ----------------------------------------------
    # Add recommendations
    # ----------------------------------------------

    for anomaly in unified_report.values():

        anomaly["recommendation"] = get_recommendation(anomaly)

    return unified_report


# --------------------------------------------------
# 3. Generate report summary
# --------------------------------------------------

def get_report_summary(unified_report):

    summary = {
        "total_anomalies": len(unified_report),
        "level_counts": {},
        "detection_source_counts": {},
        "source_file_counts": {},
        "security_alerts": 0
    }

    security_keywords = [
        "sql injection",
        "failed login",
        "unauthorized",
        "brute force",
        "command execution",
        "path traversal",
        "suspicious security pattern"
    ]

    for anomaly in unified_report.values():

        # Count severity levels
        level = anomaly.get("level", "UNKNOWN").upper()

        summary["level_counts"][level] = (
            summary["level_counts"].get(level, 0) + 1
        )

        # Count detection sources
        for source in anomaly.get("sources", []):

            summary["detection_source_counts"][source] = (
                summary["detection_source_counts"].get(source, 0) + 1
            )

        # Count anomalies by source file
        source_file = anomaly.get("source_file", "unknown")

        summary["source_file_counts"][source_file] = (
            summary["source_file_counts"].get(source_file, 0) + 1
        )

        # Check whether the anomaly is security-related
        text_to_check = " ".join([
            str(anomaly.get("message", "")),
            str(anomaly.get("reason", "")),
            str(anomaly.get("reasons", "")),
            str(anomaly.get("security_indicators", ""))
        ]).lower()

        is_security_related = (
            anomaly.get("has_security_signal", False)
            or anomaly.get("security_indicators")
            or "SECURITY" in anomaly.get("sources", [])
            or any(
                keyword in text_to_check
                for keyword in security_keywords
            )
        )

        if is_security_related:
            summary["security_alerts"] += 1

    return summary
