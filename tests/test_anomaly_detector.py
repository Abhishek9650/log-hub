
from loghub.anomaly_detector import (
    detect_error_volume,
    detect_time_window_anomalies
)
from loghub.anomaly_detector import detect_repeated_error


# Helper function
def create_log(level, timestamp, line_number):
    return {
        "level": level,
        "timestamp": timestamp,
        "message": "Database connection timeout",
        "line_number": line_number
    }


# Test 1: Error volume detection
def test_error_volume_detection():

    logs = [
        {"level": "ERROR", "line_number": 1},
        {"level": "ERROR", "line_number": 2},
        {"level": "CRITICAL", "line_number": 3},
        {"level": "ERROR", "line_number": 4},
        {"level": "CRITICAL", "line_number": 5}
    ]

    result = detect_error_volume(logs)

    assert result is not None
    assert result["count"] == 5
    assert result["line_numbers"] == [1, 2, 3, 4, 5]


# Test 2: Exactly 5 errors within 60 seconds
def test_five_errors_within_60_seconds():

    timestamps = [
        "2026-10-17 10:00:00",
        "2026-10-17 10:00:15",
        "2026-10-17 10:00:30",
        "2026-10-17 10:00:45",
        "2026-10-17 10:01:00"
    ]

    logs = [
        create_log("ERROR", timestamp, i)
        for i, timestamp in enumerate(timestamps, start=1)
    ]

    report = {}

    detect_time_window_anomalies(logs, report)

    assert len(report) == 5


# Test 3: Errors spread across 61 seconds
def test_five_errors_spread_across_61_seconds():

    timestamps = [
        "2026-10-17 10:00:00",
        "2026-10-17 10:00:15",
        "2026-10-17 10:00:30",
        "2026-10-17 10:00:45",
        "2026-10-17 10:01:01"
    ]

    logs = [
        create_log("ERROR", timestamp, i)
        for i, timestamp in enumerate(timestamps, start=1)
    ]

    report = {}

    detect_time_window_anomalies(logs, report)

    assert len(report) == 0


# Test 4: Unsorted logs
def test_unsorted_logs():

    logs = [
        create_log("ERROR", "2026-10-17 10:00:40", 1),
        create_log("ERROR", "2026-10-17 10:00:00", 2),
        create_log("ERROR", "2026-10-17 10:00:30", 3),
        create_log("ERROR", "2026-10-17 10:00:10", 4),
        create_log("ERROR", "2026-10-17 10:00:20", 5)
    ]

    report = {}

    detect_time_window_anomalies(logs, report)

    assert len(report) == 5


def test_repeated_error_detection():

    logs = [
        create_log("ERROR", "2026-10-17 10:00:00", 1),
        create_log("ERROR", "2026-10-17 10:00:10", 2),
        create_log("CRITICAL", "2026-10-17 10:00:20", 3),
        create_log("ERROR", "2026-10-17 10:00:30", 4)
    ]

    report = {}

    detect_repeated_error(logs, report)

    assert len(report) == 4

    for line_number in report:
        assert "Repeated error detected (4 occurrences)" in report[line_number]["reasons"]


def test_repeated_error_below_threshold():

    logs = [
        create_log("ERROR", "2026-10-17 10:00:00", 1),
        create_log("ERROR", "2026-10-17 10:00:10", 2)
    ]

    report = {}

    detect_repeated_error(logs, report)

    assert len(report) == 0

def test_four_errors_within_60_seconds():

    timestamps = [
        "2026-10-17 10:00:00",
        "2026-10-17 10:00:15",
        "2026-10-17 10:00:30",
        "2026-10-17 10:00:45"
    ]

    logs = [
        create_log("ERROR", timestamp, i)
        for i, timestamp in enumerate(timestamps, start=1)
    ]

    report = {}

    detect_time_window_anomalies(logs, report)

    assert len(report) == 0

def test_invalid_timestamps():

    logs = [
        create_log("ERROR", "invalid-date", 1),
        create_log("ERROR", "2026-10-17 10:00:10", 2),
        create_log("ERROR", "2026-10-17 10:00:20", 3),
        create_log("ERROR", "2026-10-17 10:00:30", 4),
        create_log("ERROR", "2026-10-17 10:00:40", 5)
    ]

    report = {}

    detect_time_window_anomalies(logs, report)

    assert len(report) == 0



import pytest

from loghub.dataset_loader import (
    parse_apache_line,
    parse_linux_line,
    load_dataset
)


def test_apache_complete_log():

    line = (
        "[Thu Jun 09 06:07:04 2005] "
        "[notice] LDAP: Built with OpenLDAP LDAP SDK"
    )

    result = parse_apache_line(line, 1)

    assert result["timestamp"] == "2005-06-09T06:07:04"
    assert result["level"] == "INFO"
    assert result["message"] == "LDAP: Built with OpenLDAP LDAP SDK"
    assert result["source"] == "Apache"
    assert result["parse_status"] == "complete"


def test_apache_partial_log():

    line = "script not found or unable to stat"

    result = parse_apache_line(line, 10)

    assert result["timestamp"] is None
    assert result["level"] == "UNKNOWN"
    assert result["message"] == line
    assert result["parse_status"] == "partial"


def test_linux_standard_log():

    line = "Jun  9 06:06:20 combo syslogd 1.4.1: restart."

    result = parse_linux_line(line, 1)

    assert result["timestamp"] == "Jun  9 06:06:20"
    assert result["host"] == "combo"
    assert result["process"] == "syslogd 1.4.1"
    assert result["message"] == "restart."
    assert result["level"] == "UNKNOWN"


def test_linux_fallback_log():

    line = "Sep 28 09:09:19 combo exiting on signal 15"

    result = parse_linux_line(line, 20)

    assert result["host"] == "combo"
    assert result["process"] is None
    assert result["message"] == "exiting on signal 15"


def test_unsupported_dataset_type():

    with pytest.raises(ValueError):
        load_dataset("data/raw/Apache.log", "unknown")


def test_dataset_line_numbers(tmp_path):

    file_path = tmp_path / "apache_test.log"

    file_path.write_text(
        "[Thu Jun 09 06:07:04 2005] [notice] Server started\n"
        "script not found or unable to stat\n",
        encoding="utf-8"
    )

    valid_logs, invalid_logs = load_dataset(
        str(file_path),
        "apache"
    )

    assert len(valid_logs) == 2
    assert len(invalid_logs) == 0

    assert valid_logs[0]["line_number"] == 1
    assert valid_logs[1]["line_number"] == 2
    assert valid_logs[1]["parse_status"] == "partial"
