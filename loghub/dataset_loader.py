
import re
from datetime import datetime


# Apache log pattern
APACHE_PATTERN = re.compile(
    r"^\[(?P<timestamp>.*?)\]\s+"
    r"\[(?P<level>[a-zA-Z]+)\]\s+"
    r"(?P<message>.*)$"
)


# Linux syslog pattern
LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^:]+):\s*"
    r"(?P<message>.*)$"
)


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



def parse_apache_line(line, line_number):

    match = APACHE_PATTERN.match(line.strip())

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
                    data["level"].lower(), "UNKNOWN"
                ),
                "message": data["message"],
                "line_number": line_number,
                "source": "Apache",
                "raw_level": data["level"],
                "parse_status": "complete"
            }

        except ValueError:
            pass

    # Preserve messages without timestamp or severity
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



def parse_linux_line(line, line_number):

    match = LINUX_PATTERN.match(line.strip())

    if match:
        data = match.groupdict()

        return {
            "timestamp": data["timestamp"],
            "level": "UNKNOWN",
            "message": data["message"],
            "line_number": line_number,
            "source": "Linux",
            "host": data["host"],
            "process": data["process"].strip()
        }

    # Handle Linux messages without process: prefix
    fallback_pattern = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<message>.+)$"
    )

    match = fallback_pattern.match(line.strip())

    if match:
        data = match.groupdict()

        return {
            "timestamp": data["timestamp"],
            "level": "UNKNOWN",
            "message": data["message"],
            "line_number": line_number,
            "source": "Linux",
            "host": data["host"],
            "process": None
        }

    return None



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

    with open(file_path, "r", encoding="utf-8", errors="replace") as file:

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
