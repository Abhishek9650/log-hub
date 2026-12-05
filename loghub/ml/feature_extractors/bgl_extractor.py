
import math
import pandas as pd
from collections import Counter


# ==========================================
# FEATURE CONFIGURATION
# ==========================================

FEATURE_NAMES = [
    "severity_score",
    "hour_sin",
    "hour_cos",
    "event_frequency_log",
    "template_frequency_log",
    "component_frequency_log",
    "node_repeat_log",
    "message_length_log",
    "digit_ratio",
    "special_char_ratio"
]

SEVERITY_MAPPING = {
    "INFO": 1,
    "WARNING": 2,
    "ERROR": 3,
    "SEVERE": 4,
    "FATAL": 5
}


# ==========================================
# 1. FIT FREQUENCY STATISTICS
# ==========================================

def fit_bgl_statistics(logs):

    event_counts = Counter()
    template_counts = Counter()
    component_counts = Counter()

    for log in logs:

        event_id = str(log.get("EventId") or "UNKNOWN")
        template = str(log.get("event_template") or "UNKNOWN")
        component = str(log.get("component") or "UNKNOWN")

        event_counts[event_id] += 1
        template_counts[template] += 1
        component_counts[component] += 1

    return {
        "event_counts": dict(event_counts),
        "template_counts": dict(template_counts),
        "component_counts": dict(component_counts)
    }


# ==========================================
# 2. FEATURE EXTRACTION
# ==========================================

def extract_bgl_features(logs, statistics):

    if not logs:
        return []

    if statistics is None:
        raise ValueError("BGL statistics are required.")

    event_counts = statistics["event_counts"]
    template_counts = statistics["template_counts"]
    component_counts = statistics["component_counts"]

    features = []

    for log in logs:

        # Severity
        level = str(log.get("level") or "UNKNOWN").upper()

        severity_score = SEVERITY_MAPPING.get(level, 0)

        # Timestamp
        timestamp = pd.to_datetime(
            log.get("timestamp"),
            utc=True,
            errors="coerce"
        )

        if pd.isna(timestamp):

            hour_sin = 0.0
            hour_cos = 0.0

        else:

            hour = (
                timestamp.hour
                + timestamp.minute / 60
                + timestamp.second / 3600
            )

            angle = 2 * math.pi * hour / 24

            hour_sin = math.sin(angle)
            hour_cos = math.cos(angle)

        # Event frequency from training statistics
        event_id = str(log.get("EventId") or "UNKNOWN")

        event_frequency_log = math.log1p(
            event_counts.get(event_id, 0)
        )

        # Template frequency
        template = str(
            log.get("event_template") or "UNKNOWN"
        )

        template_frequency_log = math.log1p(
            template_counts.get(template, 0)
        )

        # Component frequency
        component = str(
            log.get("component") or "UNKNOWN"
        )

        component_frequency_log = math.log1p(
            component_counts.get(component, 0)
        )

        # Node repetition
        try:
            node_repeat = float(
                log.get("NodeRepeat") or 0
            )
        except (ValueError, TypeError):
            node_repeat = 0.0

        node_repeat_log = math.log1p(
            max(0, node_repeat)
        )

        # Message characteristics
        message = str(log.get("message") or "")

        message_length_log = math.log1p(len(message))

        digit_ratio = (
            sum(char.isdigit() for char in message) / len(message)
            if message else 0.0
        )

        special_char_ratio = (
            sum(
                not char.isalnum() and not char.isspace()
                for char in message
            ) / len(message)
            if message else 0.0
        )

        feature_row = [
            severity_score,
            hour_sin,
            hour_cos,
            event_frequency_log,
            template_frequency_log,
            component_frequency_log,
            node_repeat_log,
            message_length_log,
            digit_ratio,
            special_char_ratio
        ]

        features.append(feature_row)

    return features


# ==========================================
# 3. CONVERT DATAFRAME ROWS TO LOG RECORDS
# ==========================================

def prepare_bgl_logs(df):

    logs = []

    for _, row in df.iterrows():

        logs.append({

            "timestamp": row.get("timestamp"),

            "level": row.get("level"),

            "message": row.get("message"),

            "event_template": row.get("event_template"),

            "component": row.get("component"),

            "EventId": row.get("EventId"),

            "NodeRepeat": row.get("NodeRepeat"),

            "source_file": row.get("source_file", "BGL"),

            "line_number": row.get("line_number")

        })

    return logs
