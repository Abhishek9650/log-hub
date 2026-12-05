
from loghub.dataset_preprocessor import generate_dataset_statistics


def test_dataset_statistics():

    logs = [
        {
            "level": "ERROR",
            "message": "Database timeout",
            "timestamp": "2026-10-17 10:00:00",
            "source": "Apache",
            "parse_status": "complete"
        },
        {
            "level": "ERROR",
            "message": "Database timeout",
            "timestamp": "2026-10-17 10:00:10",
            "source": "Apache",
            "parse_status": "complete"
        },
        {
            "level": "UNKNOWN",
            "message": "Unstructured message",
            "timestamp": None,
            "source": "Apache",
            "parse_status": "partial"
        }
    ]

    result = generate_dataset_statistics(logs)

    assert result["total_logs"] == 3
    assert result["complete_logs"] == 2
    assert result["partial_logs"] == 1
    assert result["missing_timestamps"] == 1
    assert result["unknown_levels"] == 1
    assert result["duplicate_messages"] == 1

    assert result["severity_distribution"]["ERROR"] == 2
    assert result["severity_distribution"]["UNKNOWN"] == 1

    assert result["source_distribution"]["Apache"] == 3


def test_empty_dataset():

    result = generate_dataset_statistics([])

    assert result["total_logs"] == 0
    assert result["complete_logs"] == 0
    assert result["partial_logs"] == 0
    assert result["duplicate_messages"] == 0


def test_source_distribution():

    logs = [
        {
            "level": "INFO",
            "message": "Server started",
            "source": "Apache",
            "parse_status": "complete"
        },
        {
            "level": "ERROR",
            "message": "Kernel failure",
            "source": "Linux",
            "parse_status": "complete"
        }
    ]

    result = generate_dataset_statistics(logs)

    assert result["source_distribution"]["Apache"] == 1
    assert result["source_distribution"]["Linux"] == 1
