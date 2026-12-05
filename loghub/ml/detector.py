
from datetime import datetime, timezone
from collections import Counter
from bisect import bisect_left, bisect_right

from sklearn.ensemble import IsolationForest

import math


# 1. Convert timestamps into comparable numeric values
def _timestamp_to_seconds(timestamp):
    """
    Convert a datetime into seconds since the Unix epoch.

    Naive timestamps are treated as UTC.
    Timezone-aware timestamps are converted using their timezone.
    """
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.timestamp()


# 2. Feature extraction
def extract_features(logs):

    if not logs:
        return []

    features = []

    severity_mapping = {
        "INFO": 1,
        "WARNING": 2,
        "ERROR": 3,
        "CRITICAL": 4
    }

    suspicious_keywords = [
        "failed login",
        "unauthorized",
        "sql injection",
        "authentication failed",
        "connection lost",
        "cmd.exe",
        "winnt/system32",
        "%252e",
        "../",
        "union select",
        "or 1=1",
        "/etc/passwd",
        "powershell"
    ]

    # Count repeated messages
    message_counts = Counter(
        str(log.get("message") or "").strip().lower()
        for log in logs
    )

    # Parse timestamps and preserve original log order
    timestamps = []

    for log in logs:
        try:
            timestamp = datetime.fromisoformat(
                str(log.get("timestamp", ""))
            )

            timestamp_seconds = _timestamp_to_seconds(
                timestamp
            )

        except (ValueError, TypeError, OverflowError):
            timestamp_seconds = None

        timestamps.append(timestamp_seconds)

    # Sort valid timestamps for efficient frequency calculation
    sorted_timestamps = sorted(
        timestamp
        for timestamp in timestamps
        if timestamp is not None
    )

    # Calculate logs within a 60-second window
    frequency_counts = []

    for timestamp in timestamps:

        if timestamp is None:
            frequency_counts.append(0)
            continue

        window_start = timestamp - 60
        window_end = timestamp + 60

        left_index = bisect_left(
            sorted_timestamps,
            window_start
        )

        right_index = bisect_right(
            sorted_timestamps,
            window_end
        )

        frequency_in_window = (
            right_index - left_index
        )

        frequency_counts.append(
            frequency_in_window
        )

    # Build feature rows
    for i, log in enumerate(logs):

        # Severity score
        level = str(
            log.get("level") or "UNKNOWN"
        ).upper()

        severity_score = severity_mapping.get(
            level, 0
        )

        # Message
        message = str(
            log.get("message") or ""
        )

        message_length = len(message)

        # Extract hour
        try:
            timestamp = datetime.fromisoformat(
                str(log.get("timestamp", ""))
            )

            hour = timestamp.hour

        except (ValueError, TypeError):
            hour = 0

        # Suspicious keyword count
        message_lower = message.lower()

        keyword_count = sum(
            1
            for keyword in suspicious_keywords
            if keyword in message_lower
        )

        # Repeated message count
        normalized_message = (
            message.strip().lower()
        )

        repeated_message_count = message_counts[
            normalized_message
        ]

        repeated_message_count_log = math.log1p(
            repeated_message_count
        )

        # Logs within 60 seconds
        frequency_in_window = frequency_counts[i]

        frequency_in_window_log = math.log1p(
            frequency_in_window
        )

        feature_row = [
            severity_score,
            message_length,
            hour,
            keyword_count,
            repeated_message_count_log,
            frequency_in_window_log
        ]

        features.append(feature_row)

    return features


# 3. Train Isolation Forest
def train_isolation_forest(features):

    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42,
        n_jobs=-1
    )

    model.fit(features)

    return model


# 4. Detect anomalies
def detect_ml_anomalies(
    logs,
    model,
    features=None
):

    # Reuse features if already extracted
    if features is None:
        features = extract_features(logs)

    if not features:
        return []

    predictions = model.predict(features)
    scores = model.decision_function(features)

    ml_report = []

    # Known suspicious request indicators
    security_patterns = {
        "cmd.exe": "Possible command execution probe",
        "winnt/system32": "Possible Windows system path probe",
        "%252e": "Possible double-encoded path traversal",
        "../": "Possible path traversal",
        "union select": "Possible SQL injection pattern",
        "or 1=1": "Possible SQL injection pattern",
        "/etc/passwd": "Possible sensitive file access probe",
        "powershell": "Possible PowerShell command probe"
    }

    for i, prediction in enumerate(predictions):

        log = logs[i]
        feature_row = features[i]

        message = str(
            log.get("message") or ""
        )

        message_lower = message.lower()

        # ML detection
        is_ml_anomaly = bool(
            prediction == -1
        )

        # Independent security pattern detection
        matched_security_patterns = []

        for pattern, description in security_patterns.items():

            if pattern in message_lower:
                matched_security_patterns.append({
                    "pattern": pattern,
                    "description": description
                })

        has_security_signal = bool(
            matched_security_patterns
        )

        # Report if ML or security detection triggers
        if not is_ml_anomaly and not has_security_signal:
            continue

        # Feature values
        feature_details = {
            "severity_score": feature_row[0],
            "message_length": feature_row[1],
            "hour": feature_row[2],
            "suspicious_keyword_count": feature_row[3],
            "repeated_message_count_log": feature_row[4],
            "frequency_in_window_log": feature_row[5]
        }

        detection_sources = []

        if is_ml_anomaly:
            detection_sources.append("ML")

        if has_security_signal:
            detection_sources.append(
                "SECURITY_RULE"
            )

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

        # Preserve original source filename
        source_file = log.get(
            "source_file", "unknown"
        )

        anomaly = {
            "source_file": source_file,
            "line_number": log.get("line_number"),
            "timestamp": log.get("timestamp"),
            "level": log.get("level", "UNKNOWN"),
            "message": message,

            "anomaly_score": round(
                float(scores[i]), 4
            ),

            "is_ml_anomaly": is_ml_anomaly,
            "has_security_signal": has_security_signal,

            "detection_sources": detection_sources,

            "security_indicators": (
                matched_security_patterns
            ),

            "reason": " | ".join(reasons),

            "feature_details": feature_details
        }

        ml_report.append(anomaly)

    return ml_report


# 5. Complete ML pipeline
def run_ml_detection(logs):

    if len(logs) < 10:
        return {
            "status": "insufficient_data",
            "message": (
                "At least 10 logs are recommended "
                "for initial ML analysis."
            ),
            "anomalies": []
        }

    # Extract features only once
    features = extract_features(logs)

    model = train_isolation_forest(
        features
    )

    ml_report = detect_ml_anomalies(
        logs,
        model,
        features=features
    )

    return {
        "status": "success",
        "total_logs": len(logs),
        "anomalies_detected": len(ml_report),
        "anomalies": ml_report
    }
