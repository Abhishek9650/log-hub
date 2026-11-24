
from datetime import datetime
from sklearn.ensemble import IsolationForest


# 1. Feature extraction
def extract_features(logs):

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
        "timeout",
        "unavailable",
        "connection lost"
    ]

    for log in logs:

        # Severity score
        level = log["level"].upper()
        severity_score = severity_mapping.get(level, 0)

        # Message length
        message = log["message"]
        message_length = len(message)

        # Extract hour from timestamp
        try:
            timestamp = datetime.fromisoformat(log["timestamp"])
            hour = timestamp.hour
        except (ValueError, TypeError):
            hour = 0

        # Count suspicious keywords
        message_lower = message.lower()

        keyword_count = 0

        for keyword in suspicious_keywords:
            if keyword in message_lower:
                keyword_count += 1

        # Combine features
        feature_row = [
            severity_score,
            message_length,
            hour,
            keyword_count
        ]

        features.append(feature_row)

    return features


# 2. Train Isolation Forest
def train_isolation_forest(features):

    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42
    )

    model.fit(features)

    return model


# 3. Detect anomalies
def detect_ml_anomalies(logs, model):

    features = extract_features(logs)

    predictions = model.predict(features)

    scores = model.decision_function(features)

    ml_report = []

    for i, prediction in enumerate(predictions):

        if prediction == -1:

            anomaly = {
                "line_number": logs[i]["line_number"],
                "timestamp": logs[i]["timestamp"],
                "level": logs[i]["level"],
                "message": logs[i]["message"],
                "anomaly_score": round(float(scores[i]), 4),
                "reason": "Unusual log pattern detected by Isolation Forest"
            }

            ml_report.append(anomaly)

    return ml_report


# 4. Complete ML pipeline
def run_ml_detection(logs):

    if len(logs) < 10:
        return {
            "status": "insufficient_data",
            "message": "At least 10 logs are recommended for initial ML analysis.",
            "anomalies": []
        }

    features = extract_features(logs)

    model = train_isolation_forest(features)

    ml_report = detect_ml_anomalies(logs, model)

    return {
        "status": "success",
        "total_logs": len(logs),
        "anomalies_detected": len(ml_report),
        "anomalies": ml_report
    }
