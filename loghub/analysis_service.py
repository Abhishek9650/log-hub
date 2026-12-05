
from .anomaly_detector import generate_anomaly_report
from .ml.detector import run_ml_detection
from .report_generator import generate_unified_report
from .security_detector import detect_security_events


# --------------------------------------------------
# 1. LLM configuration
# --------------------------------------------------

MAX_LLM_CANDIDATES = 3

LLM_CANDIDATE_KEYWORDS = [
    "exception",
    "traceback",
    "timeout",
    "timed out",
    "connection refused",
    "connection reset",
    "connection lost",
    "failed to initialize",
    "initialization failed",
    "unexpected",
    "not responding",
    "unavailable",
    "resource exhausted",
    "deadlock",
    "segmentation fault",
    "out of memory",
    "worker process",
    "dependency failure",
    "service unavailable",
    "unexpected termination"
]


# --------------------------------------------------
# 2. Generate a unique log identifier
# --------------------------------------------------

def get_log_key(log):
    source_file = log.get("source_file", "unknown")
    line_number = log.get("line_number")

    return f"{source_file}:{line_number}"


# --------------------------------------------------
# 3. Build a set of already-detected log identifiers
# --------------------------------------------------

def get_detected_log_keys(
    anomaly_report,
    ml_result,
    security_findings
):
    """
    Collect every log already selected by
    rule-based, ML or security detection.
    """

    detected_keys = set()

    # Rule-based findings
    detected_keys.update(anomaly_report.keys())

    # ML findings
    for anomaly in ml_result.get("anomalies", []):
        detected_keys.add(get_log_key(anomaly))

    # Security findings
    for finding in security_findings:
        detected_keys.add(get_log_key(finding))

    return detected_keys


# --------------------------------------------------
# 4. Select logs for LLM investigation
# --------------------------------------------------

def select_llm_candidates(
    logs,
    anomaly_report,
    ml_result,
    security_findings
):
    """
    Select only logs that:

    1. Were not detected by rules.
    2. Were not detected by ML.
    3. Were not detected by security detection.
    4. Contain at least one complex-log keyword.

    Maximum candidates are limited to MAX_LLM_CANDIDATES.
    """

    detected_keys = get_detected_log_keys(
        anomaly_report,
        ml_result,
        security_findings
    )

    candidates = []
    seen_keys = set()

    for log in logs:

        log_key = get_log_key(log)

        # Avoid duplicate logs
        if log_key in seen_keys:
            continue

        seen_keys.add(log_key)

        # Strict fallback:
        # Skip if ANY previous detector selected this log.
        if log_key in detected_keys:
            continue

        message = str(
            log.get("message") or ""
        ).lower()

        matched_keywords = [
            keyword
            for keyword in LLM_CANDIDATE_KEYWORDS
            if keyword in message
        ]

        if not matched_keywords:
            continue

        candidates.append({
            "log": log,
            "anomaly_key": log_key,
            "matched_keywords": matched_keywords
        })

        # Respect the LLM request limit
        if len(candidates) >= MAX_LLM_CANDIDATES:
            break

    return candidates


# --------------------------------------------------
# 5. Prepare context for Gemini
# --------------------------------------------------

def build_llm_context(candidate):

    log = candidate["log"]

    return f"""
You are investigating an unresolved server log for LogHub.

Source File: {log.get('source_file', 'unknown')}
Line Number: {log.get('line_number', 'unknown')}
Timestamp: {log.get('timestamp', 'unknown')}
Level: {log.get('level', 'UNKNOWN')}
Message: {log.get('message', '')}

Candidate Indicators:
{', '.join(candidate['matched_keywords'])}

Detection Status:
This log was not selected by rule-based detection,
ML anomaly detection, or security detection.

Your task:

1. Investigate the possible underlying cause.
2. Explain the operational significance.
3. Identify what additional evidence is needed.
4. Recommend practical investigation steps.
5. Distinguish observations from hypotheses.

Do not assume that this log represents a security attack.
Do not invent evidence that is not present in the log.
"""


# --------------------------------------------------
# 6. Run LLM investigation safely
# --------------------------------------------------

def run_llm_investigation(
    candidates,
    llm_results,
    llm_errors
):
    """
    Run Gemini only on unresolved candidates.

    Failures are recorded and do not stop
    the other detection layers.
    """

    if not candidates:
        print("LLM: No unresolved candidates found.")
        return

    try:

        # Import only when required
        from .llm.llm_analyzer import analyze_log

    except Exception as error:

        llm_errors.append({
            "error": (
                "LLM analyzer could not be initialized: "
                + str(error)
            )
        })

        print("LLM initialization failed:", error)
        return

    for candidate in candidates:

        anomaly_key = candidate["anomaly_key"]
        log_context = build_llm_context(candidate)

        try:

            analysis = analyze_log(log_context)

            llm_results[anomaly_key] = analysis

            print(
                f"LLM investigation completed: {anomaly_key}"
            )

        except Exception as error:

            llm_errors.append({
                "anomaly_key": anomaly_key,
                "error": str(error)
            })

            print(
                f"LLM investigation failed: {anomaly_key}: {error}"
            )

            # Continue with remaining candidates
            continue


# --------------------------------------------------
# 7. Build detection coverage statistics
# --------------------------------------------------

def build_detection_coverage(
    logs,
    anomaly_report,
    ml_result,
    security_findings,
    llm_candidates,
    llm_results,
    llm_errors
):
    """
    Track which logs were selected by each layer.

    A log may be selected by multiple detectors.
    """

    rule_keys = set(anomaly_report.keys())

    ml_keys = {
        get_log_key(anomaly)
        for anomaly in ml_result.get("anomalies", [])
    }

    security_keys = {
        get_log_key(finding)
        for finding in security_findings
    }

    llm_candidate_keys = {
        candidate["anomaly_key"]
        for candidate in llm_candidates
    }

    llm_success_keys = set(llm_results.keys())

    llm_error_keys = {
        error["anomaly_key"]
        for error in llm_errors
        if "anomaly_key" in error
    }

    all_detected_keys = (
        rule_keys | ml_keys | security_keys
    )

    log_status = []

    for log in logs:

        log_key = get_log_key(log)

        detected_by = []

        if log_key in rule_keys:
            detected_by.append("RULE")

        if log_key in ml_keys:
            detected_by.append("ML")

        if log_key in security_keys:
            detected_by.append("SECURITY")

        if log_key in llm_success_keys:
            detected_by.append("LLM")

        if detected_by:
            status = "detected"

        elif log_key in llm_error_keys:
            status = "llm_failed"

        elif log_key in llm_candidate_keys:
            status = "llm_pending"

        else:
            status = "undetected"

        log_status.append({
            "source_file": log.get("source_file", "unknown"),
            "line_number": log.get("line_number"),
            "message": log.get("message", ""),
            "detected_by": detected_by,
            "status": status
        })

    return {
        "total_logs": len(logs),

        "rule_detected": len(rule_keys),
        "ml_detected": len(ml_keys),
        "security_detected": len(security_keys),

        "detected_by_previous_layers": len(all_detected_keys),

        "llm_candidates": len(llm_candidate_keys),
        "llm_analyzed": len(llm_success_keys),
        "llm_failed": len(llm_error_keys),

        "undetected": sum(
            1 for item in log_status
            if item["status"] == "undetected"
        ),

        "log_status": log_status
    }


# --------------------------------------------------
# 8. Main LogHub analysis pipeline
# --------------------------------------------------

def analyze_logs(results, run_llm=False):
    """
    Complete LogHub analysis pipeline.

    Layer 1: Rule-based detection
    Layer 2: ML anomaly detection
    Layer 3: Security detection
    Layer 4: LLM fallback for unresolved candidates

    LLM never investigates logs already selected
    by any of the first three layers.
    """

    # ----------------------------------------------
    # Layer 1: Rule-based detection
    # ----------------------------------------------

    anomaly_report, volume_finding = (
        generate_anomaly_report(results)
    )

    # ----------------------------------------------
    # Layer 2: ML anomaly detection
    # ----------------------------------------------

    ml_result = run_ml_detection(results)

    # ----------------------------------------------
    # Layer 3: Security detection
    # ----------------------------------------------

    security_findings = detect_security_events(results)

    # ----------------------------------------------
    # Layer 4: LLM fallback
    # ----------------------------------------------

    llm_results = {}
    llm_errors = []
    llm_candidates = []

    if run_llm:

        llm_candidates = select_llm_candidates(
            results,
            anomaly_report,
            ml_result,
            security_findings
        )

        run_llm_investigation(
            llm_candidates,
            llm_results,
            llm_errors
        )

    # ----------------------------------------------
    # Layer 5: Unified report
    # ----------------------------------------------

    unified_report = generate_unified_report(
        anomaly_report,
        ml_result,
        llm_results,
        llm_candidates=llm_candidates,
        security_findings=security_findings
    )

    # ----------------------------------------------
    # Layer 6: Detection coverage
    # ----------------------------------------------

    detection_coverage = build_detection_coverage(
        results,
        anomaly_report,
        ml_result,
        security_findings,
        llm_candidates,
        llm_results,
        llm_errors
    )

    # ----------------------------------------------
    # Return complete analysis
    # ----------------------------------------------

    return {
        "anomaly_report": anomaly_report,

        "volume_finding": volume_finding,

        "ml_result": ml_result,

        "security_findings": security_findings,

        "llm_candidates_count": len(llm_candidates),

        "llm_results": llm_results,

        "llm_errors": llm_errors,

        "detection_coverage": detection_coverage,

        "unified_report": unified_report
    }
