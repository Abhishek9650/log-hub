
from loghub.dataset_loader import load_dataset
from loghub.dataset_preprocessor import normalize_dataset
from loghub.dataset_exporter import export_logs_to_csv


if __name__ == "__main__":

    # 1. Load Apache logs
    apache_logs, apache_invalid = load_dataset(
        "data/raw/Apache.log",
        "apache"
    )

    # 2. Load Linux logs
    linux_logs, linux_invalid = load_dataset(
        "data/raw/Linux.log",
        "linux"
    )

    # 3. Combine datasets
    combined_logs = apache_logs + linux_logs

    # 4. Normalize records
    normalized_logs = normalize_dataset(combined_logs)

    # 5. Export CSV
    result = export_logs_to_csv(
        normalized_logs,
        "data/processed/combined_logs.csv"
    )
 
    print("\n========== DATASET EXPORT ==========")
    print("Status:", result["status"])
    print("Records exported:", result["records_exported"])
    print("Output:", result["output_path"])

    print("\nInvalid Apache logs:", len(apache_invalid))
    print("Invalid Linux logs:", len(linux_invalid))
