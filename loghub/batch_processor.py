
from pathlib import Path

from .parser import read_logs, process_logs


def process_batch(folder_path):

    folder = Path(folder_path)

    all_results = []
    all_invalid_logs = []

    log_files = sorted(folder.glob("*.log"))

    if not log_files:
        print(f"No .log files found in {folder_path}")
        return all_results, all_invalid_logs

    for file_path in log_files:

        print(f"\nProcessing file: {file_path.name}")

        logs = read_logs(str(file_path))

        results, invalid_logs = process_logs(logs)

        # Add source filename to every valid log
        for log in results:
            log["source_file"] = file_path.name

        # Add source filename to every invalid log
        for log in invalid_logs:
            log["source_file"] = file_path.name

        all_results.extend(results)
        all_invalid_logs.extend(invalid_logs)

    return all_results, all_invalid_logs
