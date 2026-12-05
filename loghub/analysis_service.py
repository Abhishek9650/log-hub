
from .anomaly_detector import generate_anomaly_report
from .ml.detector import run_ml_detection
from .report_generator import generate_unified_report
from .security_detector import detect_security_events


# ==================================================
# 1. LLM CONFIGURATION
# ==================================================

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


# ==================================================
# 2. GENERATE A UNIQUE LOG IDENTIFIER
# ==================================================

def get_log_key(log):

    source_file = log.get("source_file", "unknown")
    line_number = log.get("line_number")

    return f"{source_file}:{line_number}"


# ==================================================
# 3. FILTER LOGS FOR ML DETECTION
# ==================================================

def filter_logs_for_ml(logs, anomaly_report):
    """
    Remove logs already detected by the rule-based
    detector.

    Only unresolved logs are passed to ML.
    Original log identifiers are preserved.
    """

    rule_detected_keys = set(anomaly_report.keys())

    ml_input_logs = []

    for log in logs:

        log_key = get_log_key(log)

        if log_key not in rule_detected_keys:

            ml_input_logs.append(log)

    excluded_count = len(logs) - len(ml_input_logs)

    return ml_input_logs, excluded_count


# ==================================================
# 4. BUILD DETECTED LOG IDENTIFIERS
# ==================================================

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


# ==================================================
# 5. SELECT LOGS FOR LLM INVESTIGATION
# ==================================================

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

        # Skip logs already selected by previous layers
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

        if len(candidates) >= MAX_LLM_CANDIDATES:
            break

    return candidates


# ==================================================
# 6. PREPARE CONTEXT FOR GEMINI
# ==================================================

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


# ==================================================
# 7. RUN LLM INVESTIGATION SAFELY
# ==================================================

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

            continue


# ==================================================
# 8. BUILD DETECTION COVERAGE STATISTICS
# ==================================================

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

            "source_file": log.get(
                "source_file",
                "unknown"
            ),

            "line_number": log.get("line_number"),

            "message": log.get("message", ""),

            "detected_by": detected_by,

            "status": status

        })

    return {

        "total_logs": len(logs),

        "rule_detected": len(rule_keys),

        "ml_input_logs": ml_result.get(
            "total_logs",
            0
        ),

        "ml_detected": len(ml_keys),

        "security_detected": len(security_keys),

        "detected_by_previous_layers": len(all_detected_keys),

        "llm_candidates": len(llm_candidate_keys),

        "llm_analyzed": len(llm_success_keys),

        "llm_failed": len(llm_error_keys),

        "undetected": sum(
            1
            for item in log_status
            if item["status"] == "undetected"
        ),

        "log_status": log_status

    }


# ==================================================
# 9. MAIN LOGHUB ANALYSIS PIPELINE
# ==================================================

def analyze_logs(results, run_llm=False):
    """
    Complete sequential LogHub analysis pipeline.

    Layer 1: Rule-based detection on all logs.
    Layer 2: ML detection only on rule-unmatched logs.
    Layer 3: Security detection independently on all logs.
    Layer 4: LLM fallback for unresolved candidates.

    LLM never investigates logs already selected
    by Rule, ML or Security.
    """

    # ----------------------------------------------
    # Layer 1: Rule-based detection
    # ----------------------------------------------

    print("\n[Layer 1] Running rule-based detection...")

    anomaly_report, volume_finding = (
        generate_anomaly_report(results)
    )

    rule_detected_count = len(anomaly_report)

    print(
        f"Rule-based findings: {rule_detected_count}"
    )

    # ----------------------------------------------
    # Filter logs before ML
    # ----------------------------------------------

    ml_input_logs, rule_excluded_count = (
        filter_logs_for_ml(
            results,
            anomaly_report
        )
    )

    print(
        f"Logs excluded from ML: {rule_excluded_count}"
    )

    print(
        f"Logs remaining for ML: {len(ml_input_logs)}"
    )

    # ----------------------------------------------
    # Layer 2: ML detection
    # ----------------------------------------------

    print("\n[Layer 2] Running ML detection...")

    if ml_input_logs:

        ml_result = run_ml_detection(
            ml_input_logs
        )

    else:

        ml_result = {

            "status": "success",

            "source": None,

            "message": (
                "All logs were already selected "
                "by rule-based detection."
            ),

            "total_logs": 0,

            "anomalies_detected": 0,

            "anomalies": []

        }

    ml_result["rule_excluded_logs"] = rule_excluded_count

    print(
        f"ML status: {ml_result.get('status')}"
    )

    print(
        f"ML anomalies detected: "
        f"{ml_result.get('anomalies_detected', 0)}"
    )

    # ----------------------------------------------
    # Layer 3: Independent security detection
    # ----------------------------------------------

    print("\n[Layer 3] Running security detection...")

    security_findings = detect_security_events(
        results
    )

    print(
        f"Security findings: {len(security_findings)}"
    )

    # ----------------------------------------------
    # Layer 4: LLM fallback
    # ----------------------------------------------

    print("\n[Layer 4] Preparing LLM fallback...")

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

        print(
            f"LLM candidates selected: {len(llm_candidates)}"
        )

        run_llm_investigation(
            llm_candidates,
            llm_results,
            llm_errors
        )

    else:

        print("LLM execution disabled.")

    # ----------------------------------------------
    # Layer 5: Unified report
    # ----------------------------------------------

    print("\n[Layer 5] Generating unified report...")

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
    # Final analysis response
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
