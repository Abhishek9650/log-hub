
from datetime import datetime


# 1. Severity-based detection
def detect_anomalies(logs, anomaly_report):

    for log in logs:
        level = log["level"].upper()

        if level in ("ERROR", "CRITICAL", "WARNING"):
            reason = f"{level} level log detected"
            add_anomaly(anomaly_report, log, reason)


# 2. Repeated error detection
def detect_repeated_error(logs, anomaly_report):

    error_counts = {}

    for log in logs:
        if log["level"].upper() in ("ERROR", "CRITICAL"):

            message = log["message"]
            line_number = log["line_number"]

            if message in error_counts:
                error_counts[message]["count"] += 1
                error_counts[message]["line_numbers"].append(line_number)

            else:
                error_counts[message] = {
                    "count": 1,
                    "line_numbers": [line_number]
                }

    for message, details in error_counts.items():

        if details["count"] >= 3:
            count = details["count"]

            for log in logs:
                if (
                    log["level"].upper() in ("ERROR", "CRITICAL")
                    and log["message"] == message
                ):
                    reason = f"Repeated error detected ({count} occurrences)"
                    add_anomaly(anomaly_report, log, reason)


# 3. Error volume detection
def detect_error_volume(logs):

    error_count = 0
    error_lines = []

    for log in logs:
        if log["level"].upper() in ("ERROR", "CRITICAL"):
            error_count += 1
            error_lines.append(log["line_number"])

    volume_finding = None

    if error_count >= 5:
        volume_finding = {
            "reason": "High ERROR/CRITICAL volume detected",
            "count": error_count,
            "line_numbers": error_lines
        }

    return volume_finding


# 4. Suspicious keyword detection
def detect_suspicious_keywords(logs, anomaly_report):

    suspicious_keywords = [
        "failed login",
        "unauthorized",
        "sql injection",
        "authentication failed"
    ]

    for log in logs:
        message = log["message"].lower()

        for keyword in suspicious_keywords:

            if keyword in message:
                reason = f"Suspicious keyword detected: {keyword}"
                add_anomaly(anomaly_report, log, reason)
                break


# 5. Time-window anomaly detection

def detect_time_window_anomalies(logs, anomaly_report):

    # Step 1: Filter ERROR and CRITICAL logs
    error_logs = []

    for log in logs:
        if log["level"].upper() in ("ERROR", "CRITICAL"):
            error_logs.append(log)

    # Step 2: Convert timestamps
    parsed_logs = []

    for log in error_logs:
        try:
            dt = datetime.fromisoformat(log["timestamp"])
            parsed_logs.append((dt, log))
        except (ValueError, TypeError):
            continue

    # Step 3: Sort chronologically
    parsed_logs.sort(key=lambda item: item[0])

    n = len(parsed_logs)

    window_seconds = 60
    threshold = 5

    if n < threshold:
        return

    # Step 4: Create difference array
    coverage = [0] * (n + 1)

    # Step 5: Two-pointer sliding window
    right = 0

    for left in range(n):

        if right < left:
            right = left

        while right < n:

            difference = (
                parsed_logs[right][0] -
                parsed_logs[left][0]
            ).total_seconds()

            if difference <= window_seconds:
                right += 1
            else:
                break

        # Check whether the window has enough errors
        if right - left >= threshold:
            coverage[left] += 1
            coverage[right] -= 1

    # Step 6: Find logs belonging to qualifying windows
    active = 0

    reason = (
        "High error frequency: "
        "5 or more ERROR/CRITICAL logs within 60 seconds"
    )

    for i in range(n):

        active += coverage[i]

        if active > 0:
            log = parsed_logs[i][1]
            add_anomaly(anomaly_report, log, reason)


# 6. Generate complete anomaly report
def generate_anomaly_report(logs):

    anomaly_report = {}

    detect_anomalies(logs, anomaly_report)

    detect_suspicious_keywords(logs, anomaly_report)

    detect_repeated_error(logs, anomaly_report)

    detect_time_window_anomalies(logs, anomaly_report)

    volume_finding = detect_error_volume(logs)

    return anomaly_report, volume_finding

# 7. Helper function
def add_anomaly(anomaly_report, log, reason):

    line_number = log["line_number"]
    source_file = log.get("source_file", "unknown")

    # Create a unique key for each file and line
    anomaly_key = f"{source_file}:{line_number}"

    if anomaly_key in anomaly_report:

        if reason not in anomaly_report[anomaly_key]["reasons"]:
            anomaly_report[anomaly_key]["reasons"].append(reason)

    else:
        anomaly_report[anomaly_key] = {
            "source_file": source_file,
            "line_number": line_number,
            "timestamp": log["timestamp"],
            "level": log["level"],
            "message": log["message"],
            "reasons": [reason]
        }

        
# '''for testing repeted_error working'''

# if __name__ == "__main__":
#     sample_logs = [
#         {"level": "ERROR", "message": "Database timeout", "line_number": 2},
#         {"level": "INFO", "message": "Server started", "line_number": 3},
#         {"level": "ERROR", "message": "Database timeout", "line_number": 4},
#         {"level": "ERROR", "message": "Payment failed", "line_number": 5},
#         {"level": "ERROR", "message": "Database timeout", "line_number": 7}
#     ]

#     repeated = detect_repeated_error(sample_logs)

#     print("Repeated errors:")
#     print(repeated)

# if __name__ == "__main__":
#     sample_logs = [
#         {"level": "ERROR", "message": "Database failed", "line_number": 2},
#         {"level": "INFO", "message": "Server started", "line_number": 3},
#         {"level": "ERROR", "message": "Payment failed", "line_number": 4},
#         {"level": "ERROR", "message": "API timeout", "line_number": 5}
#     ]

#     count, lines = detect_error_volume(sample_logs)

#     print("Total errors:", count)
#     # print("Error line numbers:", lines)