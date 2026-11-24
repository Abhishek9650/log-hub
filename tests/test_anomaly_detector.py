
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