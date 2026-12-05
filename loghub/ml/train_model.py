
import joblib
import pandas as pd

from pathlib import Path
from sklearn.ensemble import IsolationForest

from .feature_extractors.apache_extractor import (
    FEATURE_NAMES as APACHE_FEATURE_NAMES,
    fit_apache_statistics,
    extract_apache_features
)

from .feature_extractors.bgl_extractor import (
    FEATURE_NAMES as BGL_FEATURE_NAMES,
    fit_bgl_statistics,
    extract_bgl_features
)


# ==================================================
# 1. PROJECT PATHS
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = PROJECT_ROOT / "data" / "processed"

MODEL_DIR = Path(__file__).resolve().parent / "saved_model"

APACHE_DATASET = DATA_DIR / "combined_logs.csv"

BGL_TRAIN_DATASET = DATA_DIR / "bgl_train.csv"

RANDOM_STATE = 42

CONTAMINATION = 0.1

N_ESTIMATORS = 200


# ==================================================
# 2. COMMON DATA LOADER
# ==================================================

def load_dataset(dataset_path, required_columns):

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    df = pd.read_csv(dataset_path)

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns in {dataset_path.name}: "
            f"{missing_columns}"
        )

    df = df.dropna(
        subset=["message"]
    ).copy()

    print(
        f"Loaded {len(df)} records from {dataset_path.name}"
    )

    return df


# ==================================================
# 3. MODEL CREATION
# ==================================================

def create_isolation_forest(features):

    if len(features) < 10:
        raise ValueError(
            "At least 10 records are required."
        )

    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination=CONTAMINATION,
        max_samples="auto",
        max_features=1.0,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    model.fit(features)

    return model


# ==================================================
# 4. SAVE MODEL ARTIFACT
# ==================================================

def save_model(
    model,
    feature_names,
    statistics,
    dataset_name,
    training_samples,
    model_filename
):

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    model_path = MODEL_DIR / model_filename

    artifact = {

        "model": model,

        "feature_names": feature_names,

        "statistics": statistics,

        "dataset_name": dataset_name,

        "training_samples": training_samples,

        "contamination": CONTAMINATION,

        "n_estimators": N_ESTIMATORS,

        "random_state": RANDOM_STATE

    }

    joblib.dump(
        artifact,
        model_path
    )

    print("\nModel saved successfully.")
    print("Dataset:", dataset_name)
    print("Training samples:", training_samples)
    print("Features:", len(feature_names))
    print("Path:", model_path)

    return artifact


# ==================================================
# 5. TRAIN APACHE / LINUX MODEL
# ==================================================

def train_apache_model():

    print("\n================================")
    print("TRAINING APACHE / LINUX MODEL")
    print("================================")

    required_columns = [
        "timestamp",
        "level",
        "message"
    ]

    df = load_dataset(
        APACHE_DATASET,
        required_columns
    )

    logs = df.to_dict(
        orient="records"
    )

    # Learn frequency statistics from training data
    statistics = fit_apache_statistics(logs)

    # Extract features
    features = extract_apache_features(
        logs,
        statistics
    )

    # Train model
    model = create_isolation_forest(
        features
    )

    return save_model(
        model=model,
        feature_names=APACHE_FEATURE_NAMES,
        statistics=statistics,
        dataset_name="Apache/Linux",
        training_samples=len(logs),
        model_filename="apache_model.joblib"
    )


# ==================================================
# 6. TRAIN BGL MODEL
# ==================================================

def train_bgl_model():

    print("\n================================")
    print("TRAINING BGL MODEL")
    print("================================")

    required_columns = [
        "timestamp",
        "level",
        "message",
        "event_template",
        "component",
        "EventId",
        "NodeRepeat",
        "actual_label"
    ]

    df = load_dataset(
        BGL_TRAIN_DATASET,
        required_columns
    )

    # Isolation Forest learns normal patterns only.
    normal_df = df[
        df["actual_label"] == 0
    ].copy()

    if len(normal_df) < 10:
        raise ValueError(
            "Not enough normal BGL records for training."
        )

    logs = normal_df.to_dict(
        orient="records"
    )

    print(
        f"Normal training records: {len(logs)}"
    )

    # Learn BGL frequency statistics
    statistics = fit_bgl_statistics(logs)

    # Extract features
    features = extract_bgl_features(
        logs,
        statistics
    )

    # Train model
    model = create_isolation_forest(
        features
    )

    return save_model(
        model=model,
        feature_names=BGL_FEATURE_NAMES,
        statistics=statistics,
        dataset_name="BGL",
        training_samples=len(logs),
        model_filename="bgl_model.joblib"
    )


# ==================================================
# 7. TRAIN ALL MODELS
# ==================================================

def train_all_models():

    print("\n********************************")
    print("LOGHUB ML TRAINING PIPELINE")
    print("********************************")

    results = {}

    results["apache"] = train_apache_model()

    results["bgl"] = train_bgl_model()

    print("\n================================")
    print("ALL MODELS TRAINED SUCCESSFULLY")
    print("================================")

    return results


# ==================================================
# 8. MAIN
# ==================================================

if __name__ == "__main__":

    train_all_models()
