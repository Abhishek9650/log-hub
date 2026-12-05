
import pandas as pd


# ==========================================
# 1. Load the combined dataset
# ==========================================

DATASET_PATH = "data/processed/combined_logs.csv"

df = pd.read_csv(DATASET_PATH)

print("Dataset loaded successfully!")
print("Total records:", len(df))


# ==========================================
# 2. Display basic dataset information
# ==========================================

print("\nColumns:")
print(df.columns.tolist())

print("\nFirst 5 records:")
print(df.head())


# ==========================================
# 3. Handle missing values safely
# ==========================================

# Missing messages should be treated as empty strings
df["message"] = df["message"].fillna("")

# Host and process may not exist in every log format
df["host"] = df["host"].fillna("unknown")
df["process"] = df["process"].fillna("unknown")


# ==========================================
# 4. Preserve and parse timestamps
# ==========================================

# Keep the original timestamp strings
df["timestamp_raw"] = df["timestamp"].astype("string")

# Create a separate datetime column
df["timestamp_parsed"] = pd.Series(
    pd.NaT,
    index=df.index,
    dtype="datetime64[ns]"
)

# Parse Apache timestamps (they include the year)
apache_mask = df["source"] == "Apache"

df.loc[apache_mask, "timestamp_parsed"] = pd.to_datetime(
    df.loc[apache_mask, "timestamp_raw"],
    errors="coerce"
)

# Parse Linux syslog timestamps using the dataset's known year
linux_mask = df["source"] == "Linux"

linux_timestamps = (
    "2005 "
    + df.loc[linux_mask, "timestamp_raw"].str.strip()
)

df.loc[linux_mask, "timestamp_parsed"] = pd.to_datetime(
    linux_timestamps,
    format="%Y %b %d %H:%M:%S",
    errors="coerce"
)


# ==========================================
# 5. Missing value and timestamp analysis
# ==========================================

print("\nMissing values after cleaning:")
print(df.isnull().sum())

print(
    "\nRecords with valid parsed timestamps:",
    df["timestamp_parsed"].notna().sum()
)

print(
    "Records without valid parsed timestamps:",
    df["timestamp_parsed"].isna().sum()
)


# ==========================================
# 6. Severity distribution
# ==========================================

print("\nSeverity distribution:")
print(df["level"].value_counts())


# ==========================================
# 7. Source distribution
# ==========================================

print("\nSource distribution:")
print(df["source"].value_counts())


# ==========================================
# 8. Parse status distribution
# ==========================================

print("\nParse status distribution:")
print(df["parse_status"].value_counts())


# ==========================================
# 9. Duplicate message analysis
# ==========================================

duplicate_count = df["message"].duplicated().sum()

print("\nDuplicate messages:", duplicate_count)


# ==========================================
# 10. Inspect Linux logs
# ==========================================

print("\nLinux sample records:")

linux_logs = df[df["source"] == "Linux"]

print(
    linux_logs[
        [
            "timestamp_raw",
            "timestamp_parsed",
            "level",
            "message",
            "host",
            "process"
        ]
    ].head(10).to_string(index=False)
)


# ==========================================
# 11. Dataset summary
# ==========================================

print("\nDataset summary:")
print("Total records:", len(df))
print("Apache records:", len(df[apache_mask]))
print("Linux records:", len(linux_logs))

print(
    "Valid parsed timestamps:",
    df["timestamp_parsed"].notna().sum()
)

print(
    "Missing parsed timestamps:",
    df["timestamp_parsed"].isna().sum()
)

print(
    "Linux timestamps parsed:",
    df.loc[linux_mask, "timestamp_parsed"].notna().sum()
)

print(
    "Apache timestamps parsed:",
    df.loc[apache_mask, "timestamp_parsed"].notna().sum()
)
