
from loghub.dataset_preprocessor import normalize_dataset


def test_apache_normalization():

    logs = [
        {
            "timestamp": "2005-06-09T06:07:04",
            "level": "INFO",
            "message": "Server started",
            "line_number": 1,
            "source": "Apache",
            "parse_status": "complete"
        }
    ]

    result = normalize_dataset(logs)

    assert result[0]["source"] == "Apache"
    assert result[0]["host"] is None
    assert result[0]["process"] is None
    assert result[0]["parse_status"] == "complete"


def test_linux_normalization():

    logs = [
        {
            "timestamp": "Jun  9 06:06:20",
            "level": "UNKNOWN",
            "message": "restart.",
            "line_number": 1,
            "source": "Linux",
            "host": "combo",
            "process": "syslogd 1.4.1",
            "parse_status": "complete"
        }
    ]

    result = normalize_dataset(logs)

    assert result[0]["host"] == "combo"
    assert result[0]["process"] == "syslogd 1.4.1"
    assert result[0]["level"] == "UNKNOWN"
    assert result[0]["parse_status"] == "complete"


def test_empty_dataset():

    assert normalize_dataset([]) == []
    