
from loghub.dataset_loader import load_dataset
from loghub.dataset_preprocessor import generate_dataset_statistics


def print_dataset_report(name, logs):

    statistics = generate_dataset_statistics(logs)

    print(f"\n========== {name} DATASET REPORT ==========")

    print("Total logs:", statistics["total_logs"])
    print("Complete logs:", statistics["complete_logs"])
    print("Partial logs:", statistics["partial_logs"])
    print("Missing timestamps:", statistics["missing_timestamps"])
    print("Unknown levels:", statistics["unknown_levels"])
    print("Duplicate messages:", statistics["duplicate_messages"])

    print("\nSeverity Distribution:")

    for level, count in statistics["severity_distribution"].items():
        print(f"{level}: {count}")

    print("\nSource Distribution:")

    for source, count in statistics["source_distribution"].items():
        print(f"{source}: {count}")


if __name__ == "__main__":

    apache_logs, apache_invalid = load_dataset(
        "data/raw/Apache.log", "apache"
    )

    linux_logs, linux_invalid = load_dataset(
        "data/raw/Linux.log", "linux"
    )

    print_dataset_report("Apache", apache_logs)
    print_dataset_report("Linux", linux_logs)

    combined_logs = apache_logs + linux_logs

    print_dataset_report("COMBINED", combined_logs)

    print("\n========== LOADING SUMMARY ==========")
    print("Apache invalid:", len(apache_invalid))
    print("Linux invalid:", len(linux_invalid))
    print("Combined records:", len(combined_logs))
