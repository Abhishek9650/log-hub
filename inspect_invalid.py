
from loghub.dataset_loader import load_dataset


datasets = [
    ("Apache", "data/raw/Apache.log", "apache"),
    ("Linux", "data/raw/Linux.log", "linux")
]

for name, path, dataset_type in datasets:

    valid_logs, invalid_logs = load_dataset(path, dataset_type)

    print(f"\n========== {name} INVALID LOGS ==========")
    print("Total invalid:", len(invalid_logs))

    for log in invalid_logs[:15]:
        print(f"\nLine: {log['line_number']}")
        print(f"Reason: {log['reason']}")
        print(f"Raw: {log['raw']}")
