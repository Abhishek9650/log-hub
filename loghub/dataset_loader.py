
import re
from datetime import datetime


# ==========================================
# 1. Apache log pattern
# ==========================================

APACHE_PATTERN = re.compile(
    r"^\[(?P<timestamp>.*?)\]\s+"
    r"\[(?P<level>[a-zA-Z]+)\]\s+"
    r"(?P<message>.*)$"
)


# ==========================================
# 2. Linux syslog pattern
# ==========================================

LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^:]+):\s*"
    r"(?P<message>.*)$"
)


# ==========================================
# 3. Apache severity mapping
# ==========================================

APACHE_LEVEL_MAPPING = {
    "debug": "DEBUG",
    "info": "INFO",
    "notice": "INFO",
    "warn": "WARNING",
    "warning": "WARNING",
    "error": "ERROR",
    "crit": "CRITICAL",
    "alert": "CRITICAL",
    "emerg": "CRITICAL"
}


# ==========================================
# 4. Linux severity classification
# ==========================================

def classify_linux_severity(message):
    """
    Infer Linux severity from message text.

    This is heuristic classification.
    It is not the original syslog severity.
    """

    message = message.lower()

    # Error indicators
    error_patterns = [
        "error",
        "failed",
        "failure",
        "fatal",
        "panic",
        "unable to",
        "cannot",
        "not found",
        "segmentation fault"
    ]

    for pattern in error_patterns:
        if pattern in message:
            return "ERROR"

    # Warning indicators
    warning_patterns = [
        "warning",
        "warn:",
        "deprecated",
        "retrying",
        "degraded"
    ]

    for pattern in warning_patterns:
        if pattern in message:
            return "WARNING"

    # Informational indicators
    info_patterns = [
        "started",
        "startup succeeded",
        "initialized",
        "initialised",
        "loaded",
        "version",
        "registered",
        "mounted",
        "ready"
    ]

    for pattern in info_patterns:
        if pattern in message:
            return "INFO"

    # Avoid guessing when the message is unclear
    return "UNKNOWN"


# ==========================================
# 5. Parse Apache log line
# ==========================================

def parse_apache_line(line, line_number):

    match = APACHE_PATTERN.match(line.strip())

    # Case 1: Structured Apache log
    if match:

        data = match.groupdict()

        try:
            timestamp = datetime.strptime(
                data["timestamp"],
                "%a %b %d %H:%M:%S %Y"
            ).isoformat()

            return {
                "timestamp": timestamp,
                "level": APACHE_LEVEL_MAPPING.get(
                    data["level"].lower(),
                    "UNKNOWN"
                ),
                "message": data["message"],
                "line_number": line_number,
                "source": "Apache",
                "raw_level": data["level"],
                "parse_status": "complete"
            }

        except ValueError:
            pass

    # Case 2: Unstructured or partially parsed message
    if line.strip():

        return {
            "timestamp": None,
            "level": "UNKNOWN",
            "message": line.strip(),
            "line_number": line_number,
            "source": "Apache",
            "raw_level": None,
            "parse_status": "partial"
        }

    return None


# ==========================================
# 6. Parse Linux log line
# ==========================================

def parse_linux_line(line, line_number):

    line = line.strip()

    # Standard Linux syslog format
    match = LINUX_PATTERN.match(line)

    if match:

        data = match.groupdict()
        message = data["message"].strip()

        return {
            "timestamp": data["timestamp"],
            "level": classify_linux_severity(message),
            "message": message,
            "line_number": line_number,
            "source": "Linux",
            "host": data["host"],
            "process": data["process"].strip(),
            "parse_status": "complete"
        }

    # Fallback for Linux logs without a process name
    fallback_pattern = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<message>.+)$"
    )

    match = fallback_pattern.match(line)

    if match:

        data = match.groupdict()
        message = data["message"].strip()

        return {
            "timestamp": data["timestamp"],
            "level": classify_linux_severity(message),
            "message": message,
            "line_number": line_number,
            "source": "Linux",
            "host": data["host"],
            "process": None,
            "parse_status": "complete"
        }

    # Preserve unrecognised lines instead of discarding them
    return {
        "timestamp": None,
        "level": "UNKNOWN",
        "message": line,
        "line_number": line_number,
        "source": "Linux",
        "host": None,
        "process": None,
        "parse_status": "partial"
    }


# ==========================================
# 7. Load dataset
# ==========================================

def load_dataset(file_path, dataset_type):

    valid_logs = []
    invalid_logs = []

    parser_mapping = {
        "apache": parse_apache_line,
        "linux": parse_linux_line
    }

    parser = parser_mapping.get(dataset_type.lower())

    if parser is None:
        raise ValueError("Unsupported dataset type")

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            parsed_log = parser(line, line_number)

            if parsed_log:
                valid_logs.append(parsed_log)

            else:
                invalid_logs.append({
                    "line_number": line_number,
                    "raw": line.rstrip("\n"),
                    "reason": "unsupported_log_format"
                })

    return valid_logs, invalid_logs
