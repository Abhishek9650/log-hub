
def generate_dataset_statistics(logs):

    statistics = {
        "total_logs": len(logs),
        "complete_logs": 0,
        "partial_logs": 0,
        "missing_timestamps": 0,
        "unknown_levels": 0,
        "severity_distribution": {},
        "source_distribution": {},
        "duplicate_messages": 0
    }

    message_counts = {}

    for log in logs:

        # Complete and partial records
        if log.get("parse_status") == "partial":
            statistics["partial_logs"] += 1
        else:
            statistics["complete_logs"] += 1

        # Missing timestamps
        if not log.get("timestamp"):
            statistics["missing_timestamps"] += 1

        # Unknown severity
        level = log.get("level", "UNKNOWN")

        if level == "UNKNOWN":
            statistics["unknown_levels"] += 1

        # Severity distribution
        statistics["severity_distribution"][level] = (
            statistics["severity_distribution"].get(level, 0) + 1
        )

        # Source distribution
        source = log.get("source", "UNKNOWN")

        statistics["source_distribution"][source] = (
            statistics["source_distribution"].get(source, 0) + 1
        )

        # Message frequency
        message = log.get("message", "")

        message_counts[message] = message_counts.get(message, 0) + 1

    statistics["duplicate_messages"] = sum(
        count - 1
        for count in message_counts.values()
        if count > 1
    )

    return statistics


def normalize_dataset(logs):

    normalized_logs = []

    for log in logs:

        normalized_log = {
            "timestamp": log.get("timestamp"),
            "level": log.get("level", "UNKNOWN"),
            "message": log.get("message", ""),
            "source": log.get("source", "UNKNOWN"),
            "line_number": log.get("line_number"),
            "host": log.get("host"),
            "process": log.get("process"),
            "parse_status": log.get("parse_status", "partial")
        }

        normalized_logs.append(normalized_log)

    return normalized_logs
