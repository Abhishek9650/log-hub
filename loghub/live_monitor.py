
import argparse
import os
import time
from collections import deque

from .parser import process_logs
from .security_detector import detect_security_events
from .ml.detector import run_ml_detection


def monitor_log_file(
    file_path,
    poll_interval=1,
    from_start=False,
    buffer_size=100,
    ml_check_interval=10
):
    """
    Continuously monitor a log file.

    Rule-based security detection runs on every new log.
    ML detection runs periodically on a rolling buffer.
    """

    if not os.path.isfile(file_path):
        print(f"Log file not found: {file_path}")
        return

    file_path = os.path.abspath(file_path)
    source_file = os.path.basename(file_path)

    # Rolling buffer for ML analysis
    log_buffer = deque(maxlen=buffer_size)

    # Prevent the same log from generating repeated ML alerts
    alerted_ml_logs = set()

    logs_since_ml_check = 0

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        if from_start:
            line_number = 0
            file.seek(0)
        else:
            line_number = sum(1 for _ in file)
            file.seek(0, os.SEEK_END)

        print("\n========== LOGHUB LIVE MONITOR ==========")
        print("Monitoring:", file_path)
        print("Starting line:", line_number + 1)
        print("ML buffer size:", buffer_size)
        print("ML check interval:", ml_check_interval)
        print("Press Ctrl+C to stop.\n")

        try:
            while True:
                line = file.readline()

                if not line:
                    time.sleep(poll_interval)
                    continue

                line_number += 1

                # Parse the newly appended line
                parsed_logs, invalid_logs = process_logs([line])

                if invalid_logs:
                    invalid = invalid_logs[0]

                    print(
                        f"[INVALID LOG] Line {line_number}: "
                        f"{invalid.get('reason')}"
                    )
                    continue

                if not parsed_logs:
                    continue

                log = parsed_logs[0]

                # Preserve actual file location
                log["line_number"] = line_number
                log["source_file"] = source_file

                print(
                    f"[LOG] Line {line_number} | "
                    f"{log.get('level', 'UNKNOWN')} | "
                    f"{log.get('message', '')}"
                )

                # ----------------------------------
                # 1. Immediate rule-based detection
                # ----------------------------------

                findings = detect_security_events([log])

                for finding in findings:
                    print("\n========== SECURITY ALERT ==========")

                    print(
                        "Event:",
                        finding.get(
                            "event_type",
                            "Security Event"
                        )
                    )

                    print(
                        "Severity:",
                        finding.get("severity", "UNKNOWN")
                    )

                    print(
                        "Location:",
                        f"{source_file}:{line_number}"
                    )

                    print(
                        "Message:",
                        finding.get("message", "")
                    )

                    print(
                        "Reason:",
                        finding.get("reason", "")
                    )

                    print(
                        "Recommendation:",
                        finding.get("recommendation", "")
                    )

                    print("===================================\n")

                # ----------------------------------
                # 2. Add log to rolling ML buffer
                # ----------------------------------

                log_buffer.append(log)
                logs_since_ml_check += 1

                # ----------------------------------
                # 3. Run ML periodically
                # ----------------------------------

                if (
                    len(log_buffer) >= 10
                    and logs_since_ml_check >= ml_check_interval
                ):

                    logs_since_ml_check = 0

                    ml_logs = list(log_buffer)

                    ml_result = run_ml_detection(ml_logs)

                    if ml_result.get("status") != "success":
                        continue

                    anomalies = ml_result.get(
                        "anomalies",
                        []
                    )

                    for anomaly in anomalies:

                        anomaly_line = anomaly.get(
                            "line_number"
                        )

                        anomaly_message = anomaly.get(
                            "message",
                            ""
                        )

                        # Unique identifier for this log
                        alert_key = (
                            anomaly.get("source_file"),
                            anomaly_line,
                            anomaly_message
                        )

                        if alert_key in alerted_ml_logs:
                            continue

                        alerted_ml_logs.add(alert_key)

                        is_ml_anomaly = anomaly.get(
                            "is_ml_anomaly",
                            False
                        )

                        has_security_signal = anomaly.get(
                            "has_security_signal",
                            False
                        )

                        if is_ml_anomaly:
                            alert_type = "ML ANOMALY"
                        else:
                            alert_type = "ML SECURITY SIGNAL"

                        print(
                            f"\n========== {alert_type} =========="
                        )

                        print(
                            "Location:",
                            f"{source_file}:{anomaly_line}"
                        )

                        print(
                            "Level:",
                            anomaly.get("level", "UNKNOWN")
                        )

                        print(
                            "Message:",
                            anomaly_message
                        )

                        print(
                            "Anomaly score:",
                            anomaly.get("anomaly_score")
                        )

                        print(
                            "Detection sources:",
                            ", ".join(
                                anomaly.get(
                                    "detection_sources",
                                    []
                                )
                            )
                        )

                        print(
                            "Reason:",
                            anomaly.get("reason", "")
                        )

                        if has_security_signal:
                            print("Security indicators:")

                            for indicator in anomaly.get(
                                "security_indicators",
                                []
                            ):
                                print(
                                    " -",
                                    indicator.get("description"),
                                    f"(pattern: {indicator.get('pattern')})"
                                )

                        print(
                            "===================================\n"
                        )

        except KeyboardInterrupt:
            print("\nLive monitoring stopped.")
            print("Total lines observed:", line_number)


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="LogHub continuous log monitoring"
    )

    parser.add_argument(
        "file_path",
        help="Path to the log file to monitor"
    )

    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Process existing logs before monitoring new lines"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=1,
        help="Polling interval in seconds (default: 1)"
    )

    args = parser.parse_args()

    monitor_log_file(
        args.file_path,
        poll_interval=args.interval,
        from_start=args.from_start
    )
