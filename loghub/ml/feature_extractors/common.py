
import math
from datetime import datetime, timezone


def parse_timestamp(timestamp):
    """Convert timestamps into timezone-aware datetime objects."""

    if timestamp is None:
        return None

    try:
        dt = datetime.fromisoformat(str(timestamp))

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt

    except (ValueError, TypeError, OverflowError):
        return None


def cyclic_hour_features(timestamp):
    """Convert hour into cyclic sine and cosine features."""

    dt = parse_timestamp(timestamp)

    if dt is None:
        return 0.0, 0.0

    hour = (
        dt.hour
        + dt.minute / 60
        + dt.second / 3600
    )

    angle = 2 * math.pi * hour / 24

    return math.sin(angle), math.cos(angle)


def calculate_text_features(message):
    """Extract basic numerical characteristics from a message."""

    message = str(message or "")

    length = len(message)

    digit_ratio = (
        sum(char.isdigit() for char in message) / length
        if length else 0.0
    )

    uppercase_count = sum(
        char.isupper() for char in message
    )

    alphabetic_count = sum(
        char.isalpha() for char in message
    )

    uppercase_ratio = (
        uppercase_count / alphabetic_count
        if alphabetic_count else 0.0
    )

    special_ratio = (
        sum(
            not char.isalnum() and not char.isspace()
            for char in message
        ) / length
        if length else 0.0
    )

    return {
        "message_length_log": math.log1p(length),
        "digit_ratio": digit_ratio,
        "uppercase_ratio": uppercase_ratio,
        "special_char_ratio": special_ratio,
        "token_count_log": math.log1p(len(message.split()))
    }
