
import math
from collections import Counter

from .common import (
    cyclic_hour_features,
    calculate_text_features
)


FEATURE_NAMES = [
    "severity_score",
    "message_length_log",
    "hour_sin",
    "hour_cos",
    "suspicious_keyword_count",
    "digit_ratio",
    "uppercase_ratio",
    "special_char_ratio",
    "token_count_log",
    "repeated_message_count_log"
]


SEVERITY_MAPPING = {
    "DEBUG": 1,
    "INFO": 1,
    "WARNING": 2,
    "WARN": 2,
    "ERROR": 3,
    "CRITICAL": 4,
    "FATAL": 4
}


SUSPICIOUS_KEYWORDS = [
    "failed login",
    "unauthorized",
    "sql injection",
    "authentication failed",
    "connection lost",
    "cmd.exe",
    "winnt/system32",
    "%252e",
    "../",
    "union select",
    "or 1=1",
    "/etc/passwd",
    "powershell",
    "permission denied",
    "access denied",
    "segmentation fault",
    "out of memory",
    "deadlock",
    "connection refused",
    "timeout"
]


def fit_apache_statistics(logs):

    message_counts = Counter(
        str(log.get("message") or "").strip().lower()
        for log in logs
    )

    return {
        "message_counts": dict(message_counts)
    }


def extract_apache_features(logs, statistics):

    if not logs:
        return []

    if statistics is None:
        raise ValueError("Apache statistics are required.")

    message_counts = statistics["message_counts"]

    features = []

    for log in logs:

        level = str(
            log.get("level") or "UNKNOWN"
        ).upper()

        severity_score = SEVERITY_MAPPING.get(
            level, 0
        )

        message = str(
            log.get("message") or ""
        )

        message_lower = message.lower()

        hour_sin, hour_cos = cyclic_hour_features(
            log.get("timestamp")
        )

        keyword_count = sum(
            1 for keyword in SUSPICIOUS_KEYWORDS
            if keyword in message_lower
        )

        text_features = calculate_text_features(
            message
        )

        normalized_message = message.strip().lower()

        repeated_count = message_counts.get(
            normalized_message, 0
        )

        feature_row = [
            severity_score,
            text_features["message_length_log"],
            hour_sin,
            hour_cos,
            keyword_count,
            text_features["digit_ratio"],
            text_features["uppercase_ratio"],
            text_features["special_char_ratio"],
            text_features["token_count_log"],
            math.log1p(repeated_count)
        ]

        features.append(feature_row)

    return features
