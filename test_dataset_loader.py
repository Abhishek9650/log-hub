from loghub.dataset_loader import load_dataset


# Test Apache dataset
apache_logs, apache_invalid = load_dataset(
    "data/raw/Apache.log",
    "apache"
)

print("\n========== APACHE DATASET ==========")
print("Valid logs:", len(apache_logs))
print("Invalid logs:", len(apache_invalid))
print("First parsed log:", apache_logs[0])


# Test Linux dataset
linux_logs, linux_invalid = load_dataset(
    "data/raw/Linux.log",
    "linux"
)

print("\n========== LINUX DATASET ==========")
print("Valid logs:", len(linux_logs))
print("Invalid logs:", len(linux_invalid))
print("First parsed log:", linux_logs[0])