
from loghub.report_generator import generate_unified_report


def test_rule_only_anomaly():

    rule_report = {
        3: {
            "timestamp": "2026-10-17 10:00:10",
            "level": "ERROR",
            "message": "Database timeout",
            "reasons": ["ERROR level log detected"]
        }
    }

    ml_result = {
        "status": "success",
        "anomalies": []
    }

    report = generate_unified_report(rule_report, ml_result)

    assert report[3]["sources"] == ["RULE"]
    assert "ERROR level log detected" in report[3]["reasons"]


def test_ml_only_anomaly():

    rule_report = {}

    ml_result = {
        "status": "success",
        "anomalies": [
            {
                "line_number": 5,
                "timestamp": "2026-10-17 10:00:15",
                "level": "INFO",
                "message": "Unusual server activity",
                "anomaly_score": -0.25
            }
        ]
    }

    report = generate_unified_report(rule_report, ml_result)

    assert report[5]["sources"] == ["ML"]
    assert report[5]["ml_score"] == -0.25


def test_anomaly_detected_by_both_engines():

    rule_report = {
        8: {
            "timestamp": "2026-10-17 10:00:20",
            "level": "WARNING",
            "message": "SQL injection attempt detected",
            "reasons": ["WARNING level log detected"]
        }
    }

    ml_result = {
        "status": "success",
        "anomalies": [
            {
                "line_number": 8,
                "timestamp": "2026-10-17 10:00:20",
                "level": "WARNING",
                "message": "SQL injection attempt detected",
                "anomaly_score": -0.30
            }
        ]
    }

    report = generate_unified_report(rule_report, ml_result)

    assert report[8]["sources"] == ["RULE", "ML"]
    assert len(report[8]["reasons"]) == 2
    assert report[8]["ml_score"] == -0.30


def test_insufficient_ml_data():

    rule_report = {}

    ml_result = {
        "status": "insufficient_data",
        "message": "At least 10 logs are recommended.",
        "anomalies": []
    }

    report = generate_unified_report(rule_report, ml_result)

    assert report == {}


def test_original_rule_report_is_not_modified():

    rule_report = {
        3: {
            "timestamp": "2026-10-17 10:00:10",
            "level": "ERROR",
            "message": "Database timeout",
            "reasons": ["ERROR level log detected"]
        }
    }

    ml_result = {
        "status": "success",
        "anomalies": []
    }

    generate_unified_report(rule_report, ml_result)

    assert "sources" not in rule_report[3]
    assert len(rule_report[3]["reasons"]) == 1
