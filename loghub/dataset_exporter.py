
import csv
import os


def export_logs_to_csv(logs, output_path):

    if not logs:
        raise ValueError("Cannot export an empty dataset.")

    os.makedirs(
        os.path.dirname(output_path) or ".",
        exist_ok=True
    )

    fieldnames = [
        "timestamp",
        "level",
        "message",
        "source",
        "line_number",
        "host",
        "process",
        "parse_status"
    ]

    with open(
        output_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(logs)

    return {
        "status": "success",
        "records_exported": len(logs),
        "output_path": output_path
    }
