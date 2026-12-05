
import pandas as pd
from pathlib import Path

from sklearn.model_selection import train_test_split


# ==========================================
# 1. PROJECT PATHS
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent

DATA_DIR = PROJECT_ROOT / "data" / "processed"

INPUT_PATH = DATA_DIR / "BGL_2k.log_structured.csv"


# ==========================================
# 2. LOAD AND PREPARE DATASET
# ==========================================

def prepare_bgl_dataset():

    print("Loading BGL dataset...")

    df = pd.read_csv(INPUT_PATH)

    # Preserve original alert category
    df["alert_category"] = df["Label"].fillna("-")

    # Binary labels: 0 = normal, 1 = alert
    df["actual_label"] = (
        df["Label"].fillna("-") != "-"
    ).astype(int)

    # Convert Unix timestamp
    df["timestamp"] = pd.to_datetime(
        df["Timestamp"],
        unit="s",
        utc=True
    )

    # Standardize field names
    df["message"] = df["Content"].fillna("")

    df["event_template"] = (
        df["EventTemplate"].fillna("UNKNOWN")
    )

    df["component"] = (
        df["Component"].fillna("UNKNOWN")
    )

    df["level"] = (
        df["Level"].fillna("UNKNOWN").str.upper()
    )

    df["source_file"] = "BGL"

    df["line_number"] = df["LineId"]

    columns = [
        "line_number",
        "timestamp",
        "level",
        "message",
        "event_template",
        "component",
        "Node",
        "NodeRepeat",
        "Type",
        "EventId",
        "alert_category",
        "actual_label",
        "source_file"
    ]

    prepared_df = df[columns].copy()

    return prepared_df


# ==========================================
# 3. SPLIT TRAIN, VALIDATION AND TEST
# ==========================================

def split_dataset(df):

    # First split: 70% training, 30% temporary
    train_df, temporary_df = train_test_split(
        df,
        test_size=0.30,
        random_state=42,
        stratify=df["actual_label"]
    )

    # Second split: 15% validation, 15% testing
    validation_df, test_df = train_test_split(
        temporary_df,
        test_size=0.50,
        random_state=42,
        stratify=temporary_df["actual_label"]
    )

    return train_df, validation_df, test_df


# ==========================================
# 4. SAVE DATASETS
# ==========================================

def save_datasets(train_df, validation_df, test_df):

    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    train_df.to_csv(
        DATA_DIR / "bgl_train.csv",
        index=False
    )

    validation_df.to_csv(
        DATA_DIR / "bgl_validation.csv",
        index=False
    )

    test_df.to_csv(
        DATA_DIR / "bgl_test.csv",
        index=False
    )

    print("\nAll datasets saved successfully!")


# ==========================================
# 5. DISPLAY DATASET SUMMARY
# ==========================================

def display_summary(train_df, validation_df, test_df):

    datasets = {
        "TRAINING": train_df,
        "VALIDATION": validation_df,
        "TESTING": test_df
    }

    print("\n========== DATASET SUMMARY ==========")

    for name, dataset in datasets.items():

        normal_count = (
            dataset["actual_label"] == 0
        ).sum()

        alert_count = (
            dataset["actual_label"] == 1
        ).sum()

        print(f"\n{name} DATASET")

        print("Total records:", len(dataset))
        print("Normal records:", normal_count)
        print("Alert records:", alert_count)

        print(
            "Alert percentage:",
            round(alert_count / len(dataset) * 100, 2),
            "%"
        )

    print("\n=====================================")


# ==========================================
# 6. MAIN
# ==========================================

if __name__ == "__main__":

    df = prepare_bgl_dataset()

    print("Total records:", len(df))

    train_df, validation_df, test_df = (
        split_dataset(df)
    )

    save_datasets(
        train_df,
        validation_df,
        test_df
    )

    display_summary(
        train_df,
        validation_df,
        test_df
    )
