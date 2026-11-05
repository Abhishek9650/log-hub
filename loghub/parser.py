import re
import json


def read_logs(file_path):
    """Read log lines from a file."""
    with open(file_path, "r", encoding="utf-8") as file:
        return file.readlines()


def parse_log(logs):
    """Parse standard text logs using regex."""
    pattern = (
        r"(\d{4}-\d{2}-\d{2})\s+"
        r"(\d{2}:\d{2}:\d{2})\s+"
        r"(\w+)\s+(.*)"
    )

    match = re.match(pattern, logs.strip())

    if match:
        return match.groups()

    return None

def parse_bracket_log(logs):
    pattern = (
        r"\[(\w+)\]\s+"
        r"(\d{4}-\d{2}-\d{2})\s+"
        r"(\d{2}:\d{2}:\d{2})\s+-\s+"
        r"(.*)"
    )

    match = re.match(pattern, logs.strip())

    if match:
        return match.groups()

    return None


def json_parse_log(logs):
    """Parse a JSON log line."""
    try:
        return json.loads(logs)
    except json.JSONDecodeError:
        return None


def log_to_dict(parts):
    """Convert parsed text fields into a standard dictionary."""
    if parts is None or len(parts) != 4:
        return None

    date, time, level, message = parts

    return {
        "timestamp": f"{date} {time}",
        "level": level,
        "message": message
    }


def validate_json_log(parsed_log):
    """Check whether a parsed JSON log has valid required fields."""
    required_fields = ("timestamp", "level", "message")

    if not isinstance(parsed_log, dict):
        return False

    for field in required_fields:
        value = parsed_log.get(field)

        if not isinstance(value, str) or not value.strip():
            return False

    return True



def process_logs(logs):
    """Parse logs and preserve records that cannot be parsed."""
    results = []
    invalid_logs = []

    for line_number, log in enumerate(logs, start=1):
        raw_log = log.strip()

        # Ignore blank lines.
        if not raw_log:
            continue

        # JSON log handling.
        if raw_log.startswith("{"):
            parsed_log = json_parse_log(raw_log)

            if parsed_log is None:
                invalid_logs.append({
                    "line_number": line_number,
                    "raw": raw_log,
                    "reason": "invalid_json"
                })
                continue

            if not validate_json_log(parsed_log):
                invalid_logs.append({
                    "line_number": line_number,
                    "raw": raw_log,
                    "reason": "invalid_json_fields"
                })
                continue

        else:
            # Try standard text format first.
            parts = parse_log(raw_log)

            if parts is not None:
                parsed_log = log_to_dict(parts)

                if parsed_log is None:
                    invalid_logs.append({
                        "line_number": line_number,
                        "raw": raw_log,
                        "reason": "invalid_text_format"
                    })
                    continue

            else:
                # If standard parsing fails, try bracket-style format.
                bracket_parts = parse_bracket_log(raw_log)

                if bracket_parts is not None:
                    level, date, time, message = bracket_parts

                    parsed_log = {
                        "timestamp": f"{date} {time}",
                        "level": level,
                        "message": message
                    }

                else:
                    invalid_logs.append({
                        "line_number": line_number,
                        "raw": raw_log,
                        "reason": "unsupported_text_format"
                    })
                    continue

        # Preserve the original line number.
        parsed_log["line_number"] = line_number
        results.append(parsed_log)

    return results, invalid_logs


if __name__ == "__main__":
    logs = read_logs("data/sample_logs.log")

    results, invalid_logs = process_logs(logs)

    print("Valid logs:")
    for log in results:
        print(log)

    print("\nInvalid logs:")
    for log in invalid_logs:
        print(log)

    print(f"\nTotal valid logs: {len(results)}")
    print(f"Total invalid logs: {len(invalid_logs)}")
