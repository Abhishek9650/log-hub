
from .model_registry import predict_logs


# ==================================================
# 1. SECURITY PATTERNS
# ==================================================

SECURITY_PATTERNS = {

    "cmd.exe":
        "Possible command execution probe",

    "winnt/system32":
        "Possible Windows system path probe",

    "%252e":
        "Possible double-encoded path traversal",

    "../":
        "Possible path traversal",

    "union select":
        "Possible SQL injection pattern",

    "or 1=1":
        "Possible SQL injection pattern",

    "/etc/passwd":
        "Possible sensitive file access probe",

    "powershell":
        "Possible PowerShell command probe",

    "sql injection":
        "Possible SQL injection attempt",

    "unauthorized":
        "Possible unauthorized access attempt",

    "failed login":
        "Possible login failure",

    "authentication failed":
        "Possible authentication failure",

    "permission denied":
        "Possible unauthorized permission access",

    "access denied":
        "Possible access restriction"
}


# ==================================================
# 2. SECURITY PATTERN DETECTION
# ==================================================

def detect_security_patterns(message):

    message_lower = str(message or "").lower()

    matched_patterns = []

    for pattern, description in SECURITY_PATTERNS.items():

        if pattern in message_lower:

            matched_patterns.append({
                "pattern": pattern,
                "description": description
            })

    return matched_patterns


# ==================================================
# 3. FORMAT ANOMALY REPORT
# ==================================================

def detect_ml_anomalies(
    logs,
    predictions,
    scores,
    features,
    feature_names,
    source
):
    """
    Combines ML anomaly predictions and independent
    security pattern detection.

    Prediction convention:
        1 = Anomaly
        0 = Normal
    """

    if not (
        len(logs)
        == len(predictions)
        == len(scores)
        == len(features)
    ):
        raise ValueError(
            "Logs, predictions, scores and features "
            "must have equal lengths."
        )

    ml_report = []

    for i, log in enumerate(logs):

        prediction = predictions[i]
        score = scores[i]
        feature_row = features[i]

        message = str(log.get("message") or "")

        # ------------------------------------------
        # A. ML prediction
        # ------------------------------------------

        # Updated convention:
        # 1 = Anomaly
        # 0 = Normal

        is_ml_anomaly = bool(
            int(prediction) == 1
        )

        # ------------------------------------------
        # B. Independent security detection
        # ------------------------------------------

        security_indicators = detect_security_patterns(
            message
        )

        has_security_signal = bool(
            security_indicators
        )

        # Skip logs without any findings
        if not is_ml_anomaly and not has_security_signal:
            continue

        # ------------------------------------------
        # C. Detection sources
        # ------------------------------------------

        detection_sources = []

        if is_ml_anomaly:
            detection_sources.append("ML")

        if has_security_signal:
            detection_sources.append("SECURITY_RULE")

        # ------------------------------------------
        # D. Detection reasons
        # ------------------------------------------

        reasons = []

        if is_ml_anomaly:
            reasons.append(
                "Unusual combination of log features "
                "detected by Isolation Forest"
            )

        if has_security_signal:
            reasons.append(
                "Suspicious security pattern detected"
            )

        # ------------------------------------------
        # E. Feature details
        # ------------------------------------------

        feature_details = {

            name: round(float(value), 4)

            for name, value in zip(
                feature_names,
                feature_row
            )

        }

        # ------------------------------------------
        # F. Source filename
        # ------------------------------------------

        source_file = log.get(
            "source_file",
            log.get(
                "source",
                source.upper()
            )
        )

        # ------------------------------------------
        # G. Final anomaly object
        # ------------------------------------------

        anomaly = {

            "source_file": source_file,

            "line_number": log.get(
                "line_number",
                log.get("LineId")
            ),

            "timestamp": str(
                log.get("timestamp", "")
            ),

            "level": log.get(
                "level",
                log.get("Level", "UNKNOWN")
            ),

            "message": message,

            "model_source": source,

            "anomaly_score": round(
                float(score),
                4
            ),

            "is_ml_anomaly": is_ml_anomaly,

            "has_security_signal": has_security_signal,

            "detection_sources": detection_sources,

            "security_indicators": security_indicators,

            "reason": " | ".join(reasons),

            "feature_details": feature_details

        }

        ml_report.append(anomaly)

    return ml_report


# ==================================================
# 4. COMPLETE ML DETECTION PIPELINE
# ==================================================

def run_ml_detection(logs, source=None):
    """
    Complete source-specific ML detection pipeline.

    1. Selects the appropriate model.
    2. Extracts source-specific features.
    3. Applies the saved anomaly threshold.
    4. Runs independent security pattern detection.
    5. Returns a unified anomaly report.
    """

    if not logs:

        return {

            "status": "success",

            "source": source,

            "total_logs": 0,

            "anomalies_detected": 0,

            "anomalies": []

        }

    if len(logs) < 3:

        return {

            "status": "insufficient_data",

            "message": (
                "At least 10 logs are recommended "
                "for initial ML analysis."
            ),

            "source": source,

            "total_logs": len(logs),

            "anomalies_detected": 0,

            "anomalies": []

        }

    try:

        # ------------------------------------------
        # A. Select source-specific model
        # ------------------------------------------

        result = predict_logs(
            logs,
            source=source
        )

        selected_source = result["source"]

        # ------------------------------------------
        # B. Format predictions
        # ------------------------------------------

        ml_report = detect_ml_anomalies(

            logs=logs,

            predictions=result["predictions"],

            scores=result["scores"],

            features=result["features"],

            feature_names=result["feature_names"],

            source=selected_source

        )

        # ------------------------------------------
        # C. Return unified result
        # ------------------------------------------

        return {

            "status": "success",

            "source": selected_source,

            "total_logs": len(logs),

            "anomalies_detected": len(ml_report),

            "ml_anomalies_detected": sum(
                1 for item in ml_report
                if item["is_ml_anomaly"]
            ),

            "security_signals_detected": sum(
                1 for item in ml_report
                if item["has_security_signal"]
            ),

            "threshold": result.get("threshold"),

            "anomalies": ml_report

        }

    except Exception as error:

        print(
            "ML detection failed:",
            error
        )

        return {

            "status": "error",

            "source": source,

            "message": str(error),

            "total_logs": len(logs),

            "anomalies_detected": 0,

            "anomalies": []

        }
