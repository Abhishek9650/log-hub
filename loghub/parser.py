
import csv
import json
import re
from datetime import datetime


# ---------------------------------------------------------
# Common log levels
# ---------------------------------------------------------

KNOWN_LEVELS = {
    "TRACE",
    "DEBUG",
    "INFO",
    "NOTICE",
    "WARN",
    "WARNING",
    "ERROR",
    "ERR",
    "FATAL",
    "CRITICAL",
    "CRIT",
    "ALERT",
    "EMERGENCY",
    "EMERG",
    "UNKNOWN",
}

LEVEL_ALIASES = {
    "WARN": "WARNING",
    "ERR": "ERROR",
    "CRIT": "CRITICAL",
    "EMERG": "EMERGENCY",
}


# ---------------------------------------------------------
# File reading
# ---------------------------------------------------------

def read_logs(file_path):
    """Read a log file and return its lines."""
    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:
        return file.readlines()


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

def normalize_level(level):
    """Normalize common log-level names."""
    if not level:
        return "UNKNOWN"

    level = str(level).strip().upper()
    return LEVEL_ALIASES.get(level, level)


def make_record(
    timestamp=None,
    level="UNKNOWN",
    message="",
    raw="",
    source=None,
    host=None,
    process=None,
    parse_status="complete",
    metadata=None,
):
    """Create a standardized log record."""

    record = {
        "timestamp": timestamp,
        "level": normalize_level(level),
        "message": str(message).strip(),
        "raw": raw,
        "source": source,
        "host": host,
        "process": process,
        "parse_status": parse_status,
    }

    if metadata:
        record.update(metadata)

    return record


def parse_timestamp(value):
    """
    Validate/normalize common timestamps.

    Returns the original timestamp if it is recognized.
    Returns None if the timestamp is empty or unknown.
    """

    if not value:
        return None

    value = str(value).strip()

    formats = [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%b/%Y:%H:%M:%S",
        "%b %d %H:%M:%S",
        "%b %d %H:%M:%S.%f",
    ]

    # ISO timestamps with timezone suffix.
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value
    except ValueError:
        pass

    for fmt in formats:
        try:
            datetime.strptime(value, fmt)
            return value
        except ValueError:
            continue

    return None


def valid_level(level):
    return normalize_level(level) in KNOWN_LEVELS


# ---------------------------------------------------------
# JSON logs
# ---------------------------------------------------------

def parse_json_log(raw_log):
    """Parse JSON logs with common field-name variations."""

    try:
        data = json.loads(raw_log)
    except json.JSONDecodeError:
        return None, "invalid_json"

    if not isinstance(data, dict):
        return None, "invalid_json_fields"

    # Some JSON logs store the actual fields inside "log".
    if isinstance(data.get("log"), dict):
        data = {**data, **data["log"]}

    timestamp = (
        data.get("timestamp")
        or data.get("@timestamp")
        or data.get("time")
        or data.get("datetime")
        or data.get("date")
    )

    level = (
        data.get("level")
        or data.get("severity")
        or data.get("log_level")
        or data.get("loglevel")
    )

    message = (
        data.get("message")
        or data.get("msg")
        or data.get("event")
        or data.get("log")
    )

    if isinstance(message, dict):
        message = json.dumps(message, ensure_ascii=False)

    if message is None:
        message = raw_log

    record = make_record(
        timestamp=parse_timestamp(timestamp) or timestamp,
        level=level or "UNKNOWN",
        message=message,
        raw=raw_log,
        source=data.get("source"),
        host=data.get("host"),
        process=data.get("process") or data.get("service"),
        parse_status="complete",
    )

    # Preserve additional JSON fields.
    known_fields = {
        "timestamp", "@timestamp", "time", "datetime", "date",
        "level", "severity", "log_level", "loglevel",
        "message", "msg", "event", "log",
        "source", "host", "process", "service",
    }

    for key, value in data.items():
        if key not in known_fields:
            record[key] = value

    return record, None


# ---------------------------------------------------------
# Combined CSV and ordinary CSV logs
# ---------------------------------------------------------

def normalize_header(header):
    return str(header).strip().lower().replace(" ", "_")


def parse_csv_log(raw_log, headers=None):
    """
    Parse ordinary CSV logs and combined_logs.csv rows.

    Combined CSV columns commonly include:
    timestamp, level, message, source, line_number,
    host, process, parse_status
    """

    try:
        row = next(csv.reader([raw_log], skipinitialspace=True))
    except (csv.Error, StopIteration):
        return None

    if not row:
        return None

    row = [item.strip() for item in row]

    # -----------------------------------------------------
    # CSV with a known header
    # -----------------------------------------------------

    if headers:
        mapped = {}

        for index, header in enumerate(headers):
            if index < len(row):
                mapped[normalize_header(header)] = row[index]

        timestamp = (
            mapped.get("timestamp")
            or mapped.get("@timestamp")
            or mapped.get("time")
            or None
        )

        level = (
            mapped.get("level")
            or mapped.get("severity")
            or "UNKNOWN"
        )

        message = (
            mapped.get("message")
            or mapped.get("msg")
            or mapped.get("log")
            or ""
        )

        # Accept partial combined-dataset rows.
        # Example:
        # ,UNKNOWN,script not found,Apache,2658,,,partial

        if not message:
            return None

        if timestamp and not parse_timestamp(timestamp):
            # Keep a timestamp string if it is present,
            # even if it uses a custom format.
            timestamp = timestamp

        record = make_record(
            timestamp=timestamp,
            level=level,
            message=message,
            raw=raw_log,
            source=mapped.get("source"),
            host=mapped.get("host"),
            process=mapped.get("process"),
            parse_status=mapped.get("parse_status") or "complete",
        )

        # Preserve original dataset line number separately.
        dataset_line = mapped.get("line_number")

        if dataset_line:
            try:
                record["dataset_line_number"] = int(dataset_line)
            except ValueError:
                record["dataset_line_number"] = dataset_line

        # Keep extra columns such as custom metadata.
        standard_columns = {
            "timestamp", "level", "message", "source",
            "line_number", "host", "process", "parse_status",
        }

        for key, value in mapped.items():
            if key not in standard_columns:
                record[key] = value

        return record

    # -----------------------------------------------------
    # Headerless CSV: timestamp,level,message
    # -----------------------------------------------------

    if len(row) >= 3:
        timestamp = row[0]
        level = row[1]
        message = ",".join(row[2:]).strip()

        # Require a recognizable timestamp and level so
        # Apache access logs are not mistaken for CSV.
        timestamp_ok = bool(
            re.match(
                r"^\d{4}-\d{2}-\d{2}[T\s]",
                timestamp
            )
        )

        if timestamp_ok and valid_level(level) and message:
            return make_record(
                timestamp=timestamp,
                level=level,
                message=message,
                raw=raw_log,
                parse_status="complete",
            )

    return None


# ---------------------------------------------------------
# Standard timestamped logs
# ---------------------------------------------------------

def parse_standard_log(raw_log):
    """
    Examples:
    2025-12-02 10:20:30 ERROR Database timeout
    2025-12-02T10:20:30 INFO Server started
    2025-12-02 10:20:30,123 WARNING Disk space low
    """

    pattern = re.compile(
        r"^(?P<timestamp>"
        r"\d{4}-\d{2}-\d{2}"
        r"[T\s]"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?"
        r"(?:Z|[+-]\d{2}:?\d{2})?"
        r")\s+"
        r"(?P<level>[A-Za-z]+)"
        r"(?:\s*[:\-]\s*|\s+)"
        r"(?P<message>.*)$"
    )

    match = pattern.match(raw_log)

    if not match:
        return None

    level = match.group("level")

    if not valid_level(level):
        return None

    return make_record(
        timestamp=match.group("timestamp"),
        level=level,
        message=match.group("message"),
        raw=raw_log,
        parse_status="complete",
    )


# ---------------------------------------------------------
# Bracket-style logs
# ---------------------------------------------------------

def parse_bracket_log(raw_log):
    """
    Examples:
    [ERROR] 2025-12-02 10:20:30 - Database timeout
    [2025-12-02 10:20:30] [error] Database timeout
    """

    # [LEVEL] timestamp - message
    pattern1 = re.compile(
        r"^\[(?P<level>[A-Za-z]+)\]\s+"
        r"(?P<timestamp>\d{4}-\d{2}-\d{2}"
        r"[T\s]\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?)"
        r"\s*[-:]\s*(?P<message>.*)$"
    )

    match = pattern1.match(raw_log)

    if match and valid_level(match.group("level")):
        return make_record(
            timestamp=match.group("timestamp"),
            level=match.group("level"),
            message=match.group("message"),
            raw=raw_log,
        )

    # [timestamp] [LEVEL] message
    pattern2 = re.compile(
        r"^\[(?P<timestamp>\d{4}-\d{2}-\d{2}"
        r"[T\s]\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?)\]\s+"
        r"\[(?P<level>[A-Za-z]+)\]\s*"
        r"(?P<message>.*)$"
    )

    match = pattern2.match(raw_log)

    if match and valid_level(match.group("level")):
        return make_record(
            timestamp=match.group("timestamp"),
            level=match.group("level"),
            message=match.group("message"),
            raw=raw_log,
        )

    return None


# ---------------------------------------------------------
# Apache access logs
# ---------------------------------------------------------

def parse_apache_access_log(raw_log):
    """
    Apache/Nginx common or combined access log.

    Example:
    127.0.0.1 - - [09/Jun/2005:06:07:04 +0000]
    "GET /index.html HTTP/1.1" 200 1234
    """

    pattern = re.compile(
        r'^(?P<client>\S+)\s+'
        r'(?P<ident>\S+)\s+'
        r'(?P<user>\S+)\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<request>[^"]*)"\s+'
        r'(?P<status>\d{3})\s+'
        r'(?P<size>\S+)'
        r'(?:\s+"(?P<referer>[^"]*)")?'
        r'(?:\s+"(?P<agent>[^"]*)")?'
    )

    match = pattern.match(raw_log)

    if not match:
        return None

    data = match.groupdict()

    request = data.get("request") or "-"
    status = data.get("status") or "000"

    message = (
        f'client={data["client"]} '
        f'request="{request}" '
        f'status={status} '
        f'bytes={data["size"]}'
    )

    return make_record(
        timestamp=data["timestamp"],
        level="ERROR" if int(status) >= 500 else (
            "WARNING" if int(status) >= 400 else "INFO"
        ),
        message=message,
        raw=raw_log,
        source="Apache",
        host=data["client"],
        process="apache_access",
        parse_status="complete",
        metadata={
            "http_status": int(status),
            "request": request,
            "client_ip": data["client"],
            "referer": data.get("referer"),
            "user_agent": data.get("agent"),
        },
    )


# ---------------------------------------------------------
# Apache error logs
# ---------------------------------------------------------

def parse_apache_error_log(raw_log):
    """
    Apache error log examples:

    [Thu Jun 09 06:07:05 2005] [error] message
    [Thu Jun 09 06:07:05 2005] [client 1.2.3.4] message
    """

    pattern = re.compile(
        r"^\[(?P<timestamp>[^\]]+)\]\s+"
        r"(?:\[(?P<module>[^\]]+)\]\s*)*"
        r"(?:\[pid\s+(?P<pid>\d+)(?:\:[^\]]+)?\]\s*)?"
        r"(?P<message>.*)$",
        re.IGNORECASE,
    )

    match = pattern.match(raw_log)

    if not match:
        return None

    data = match.groupdict()
    message = data.get("message") or raw_log

    # Apache error logs may contain a severity in brackets.
    severity_match = re.search(
        r"\[(emerg|alert|crit|error|warn|notice|info|debug)\]",
        raw_log,
        re.IGNORECASE,
    )

    level = (
        severity_match.group(1)
        if severity_match
        else "UNKNOWN"
    )

    return make_record(
        timestamp=data.get("timestamp"),
        level=level,
        message=message,
        raw=raw_log,
        source="Apache",
        process="apache_error",
        parse_status="complete",
        metadata={
            "pid": data.get("pid"),
            "apache_module": data.get("module"),
        },
    )


# ---------------------------------------------------------
# Linux syslog
# ---------------------------------------------------------

def parse_syslog(raw_log):
    """
    Examples:
    Jun  9 06:07:04 server sshd[1234]: Failed password
    Dec 02 18:20:30 host kernel: message
    """

    pattern = re.compile(
        r"^(?P<timestamp>"
        r"[A-Z][a-z]{2}\s+\d{1,2}\s+"
        r"\d{2}:\d{2}:\d{2}"
        r")\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<process>[\w./-]+)"
        r"(?:\[(?P<pid>\d+)\])?:\s*"
        r"(?P<message>.*)$"
    )

    match = pattern.match(raw_log)

    if not match:
        return None

    data = match.groupdict()
    message = data["message"]

    # Syslog often does not include a severity.
    # Infer only when an explicit level token exists.
    level_match = re.search(
        r"\b(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|"
        r"ERROR|ERR|CRITICAL|CRIT|ALERT|EMERGENCY)\b",
        message,
        re.IGNORECASE,
    )

    level = level_match.group(1) if level_match else "UNKNOWN"

    return make_record(
        timestamp=data["timestamp"],
        level=level,
        message=message,
        raw=raw_log,
        host=data["host"],
        process=data["process"],
        parse_status="complete",
        metadata={"pid": data.get("pid")},
    )


# ---------------------------------------------------------
# Generic key-value logs
# ---------------------------------------------------------

def parse_key_value_log(raw_log):
    """
    Example:
    level=ERROR timestamp=2025-12-02T10:20:30 message="DB failed"
    """

    level_match = re.search(
        r"\blevel\s*=\s*[\"']?([A-Za-z]+)",
        raw_log,
        re.IGNORECASE,
    )

    timestamp_match = re.search(
        r"\b(?:timestamp|time|datetime)\s*=\s*[\"']?"
        r"([0-9T:\-+.Z]+)",
        raw_log,
        re.IGNORECASE,
    )

    message_match = re.search(
        r"\b(?:message|msg)\s*=\s*"
        r"(?:\"([^\"]*)\"|'([^']*)'|(\S.*))",
        raw_log,
        re.IGNORECASE,
    )

    if not any((level_match, timestamp_match, message_match)):
        return None

    level = level_match.group(1) if level_match else "UNKNOWN"
    timestamp = (
        timestamp_match.group(1)
        if timestamp_match
        else None
    )

    if message_match:
        message = (
            message_match.group(1)
            or message_match.group(2)
            or message_match.group(3)
            or raw_log
        )
    else:
        message = raw_log

    return make_record(
        timestamp=timestamp,
        level=level,
        message=message,
        raw=raw_log,
        parse_status="complete",
    )


# ---------------------------------------------------------
# Main parser
# ---------------------------------------------------------

def process_logs(logs):
    """
    Parse a collection of log lines.

    Supported:
    1. JSON logs
    2. Combined CSV datasets
    3. Standard timestamped logs
    4. Bracket-style logs
    5. Apache access logs
    6. Apache error logs
    7. Linux syslog
    8. Key-value logs

    Unknown non-empty lines are preserved as UNKNOWN records
    so the ML layer can still inspect their message content.

    Returns:
        results, invalid_logs
    """

    if isinstance(logs, str):
        logs = logs.splitlines()

    results = []
    invalid_logs = []
    csv_headers = None

    for file_line_number, log in enumerate(logs, start=1):
        raw_log = str(log).strip()

        if not raw_log:
            continue

        # -------------------------------------------------
        # Detect combined CSV header
        # -------------------------------------------------

        try:
            first_row = next(csv.reader([raw_log]))
            normalized = [
                normalize_header(item)
                for item in first_row
            ]
        except (csv.Error, StopIteration):
            normalized = []

        if (
            "timestamp" in normalized
            and "level" in normalized
            and "message" in normalized
        ):
            csv_headers = normalized
            continue

        parsed_log = None

        # -------------------------------------------------
        # 1. JSON
        # -------------------------------------------------

        if raw_log.startswith("{"):
            parsed_log, error_reason = parse_json_log(raw_log)

            if parsed_log is None:
                invalid_logs.append({
                    "line_number": file_line_number,
                    "raw": raw_log,
                    "reason": error_reason,
                })
                continue

        # -------------------------------------------------
        # 2. CSV
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_csv_log(
                raw_log,
                headers=csv_headers,
            )

        # -------------------------------------------------
        # 3. Apache access log
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_apache_access_log(raw_log)

        # -------------------------------------------------
        # 4. Apache error log
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_apache_error_log(raw_log)

        # -------------------------------------------------
        # 5. Standard timestamped log
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_standard_log(raw_log)

        # -------------------------------------------------
        # 6. Bracket-style log
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_bracket_log(raw_log)

        # -------------------------------------------------
        # 7. Linux syslog
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_syslog(raw_log)

        # -------------------------------------------------
        # 8. Key-value log
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = parse_key_value_log(raw_log)

        # -------------------------------------------------
        # 9. Fallback
        # -------------------------------------------------

        if parsed_log is None:
            parsed_log = make_record(
                timestamp=None,
                level="UNKNOWN",
                message=raw_log,
                raw=raw_log,
                parse_status="fallback",
            )

        # -------------------------------------------------
        # Add source line information
        # -------------------------------------------------

        parsed_log["file_line_number"] = file_line_number

        if not parsed_log.get("line_number"):
            parsed_log["line_number"] = file_line_number

        results.append(parsed_log)

    return results, invalid_logs


# ---------------------------------------------------------
# Test parser directly
# ---------------------------------------------------------

if __name__ == "__main__":
    logs = read_logs("data/sample_logs.log")

    results, invalid_logs = process_logs(logs)

    print("Valid logs:", len(results))
    print("Invalid logs:", len(invalid_logs))

    for log in results[:10]:
        print(log)

    for log in invalid_logs[:10]:
        print(log)
