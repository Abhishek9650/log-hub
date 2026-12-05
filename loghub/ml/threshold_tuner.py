
import json
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from .feature_extractors.apache_extractor import (
    extract_apache_features
)

from .feature_extractors.bgl_extractor import (
    extract_bgl_features
)


# ==================================================
# 1. PROJECT PATHS
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = PROJECT_ROOT / "data" / "processed"

MODEL_DIR = Path(__file__).resolve().parent / "saved_model"

REPORT_DIR = PROJECT_ROOT / "data" / "reports"

CONFIG = {
    "apache": {
        "model": MODEL_DIR / "apache_model.joblib",
        "validation": DATA_DIR / "apache_validation.csv",
        "extractor": extract_apache_features
    },

    "bgl": {
        "model": MODEL_DIR / "bgl_model.joblib",
        "validation": DATA_DIR / "bgl_validation.csv",
        "extractor": extract_bgl_features
    }
}


# ==================================================
# 2. LOAD VALIDATION DATA
# ==================================================

def load_validation_data(source):

    config = CONFIG[source]

    validation_path = config["validation"]

    if not validation_path.exists():
        raise FileNotFoundError(
            f"Validation dataset not found: {validation_path}"
        )

    df = pd.read_csv(validation_path)

    required_columns = [
        "message",
        "timestamp",
        "level",
        "actual_label"
    ]

    missing = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing validation columns: {missing}"
        )

    df = df.dropna(
        subset=["actual_label", "message"]
    ).copy()

    df["actual_label"] = df["actual_label"].astype(int)

    if not set(df["actual_label"].unique()).issubset({0, 1}):
        raise ValueError(
            "actual_label must contain only 0 and 1."
        )

    if set(df["actual_label"].unique()) != {0, 1}:
        raise ValueError(
            "Validation data must contain both normal and alert records."
        )

    return df


# ==================================================
# 3. LOAD MODEL AND EXTRACT FEATURES
# ==================================================

def prepare_validation_features(source, df):

    config = CONFIG[source]

    model_path = config["model"]

    if not model_path.exists():
        raise FileNotFoundError(
            f"Model not found: {model_path}"
        )

    artifact = joblib.load(model_path)

    required_artifact_keys = [
        "model",
        "statistics",
        "feature_names"
    ]

    for key in required_artifact_keys:
        if key not in artifact:
            raise ValueError(
                f"Invalid model artifact: missing {key}"
            )

    logs = df.to_dict(orient="records")

    features = config["extractor"](
        logs,
        artifact["statistics"]
    )

    if len(features) != len(df):
        raise ValueError(
            "Feature count does not match validation records."
        )

    return artifact, features


# ==================================================
# 4. FIND OPTIMAL THRESHOLD
# ==================================================

def find_best_threshold(y_true, scores):

    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)

    if not np.isfinite(scores).all():
        raise ValueError(
            "Anomaly scores contain invalid numeric values."
        )

    # Isolation Forest:
    # Lower decision_function score = more anomalous.
    #
    # Prediction rule:
    # score < threshold => anomaly (1)
    # score >= threshold => normal (0)

    unique_scores = np.unique(scores)

    candidates = np.concatenate([

        [np.nextafter(unique_scores[0], -np.inf)],

        unique_scores,

        [np.nextafter(unique_scores[-1], np.inf)]

    ])

    best_result = None

    for threshold in candidates:

        predictions = (
            scores < threshold
        ).astype(int)

        precision = precision_score(
            y_true,
            predictions,
            zero_division=0
        )

        recall = recall_score(
            y_true,
            predictions,
            zero_division=0
        )

        f1 = f1_score(
            y_true,
            predictions,
            zero_division=0
        )

        accuracy = accuracy_score(
            y_true,
            predictions
        )

        # Prefer higher F1, then precision,
        # then recall when scores are tied.
        candidate_result = {

            "threshold": float(threshold),

            "accuracy": float(accuracy),

            "precision": float(precision),

            "recall": float(recall),

            "f1_score": float(f1),

            "predictions": predictions

        }

        if best_result is None:

            best_result = candidate_result

        elif (

            f1,
            precision,
            recall

        ) > (

            best_result["f1_score"],
            best_result["precision"],
            best_result["recall"]

        ):

            best_result = candidate_result

    return best_result


# ==================================================
# 5. EVALUATE SELECTED THRESHOLD
# ==================================================

def calculate_metrics(y_true, predictions):

    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    )

    return {

        "accuracy": float(
            accuracy_score(y_true, predictions)
        ),

        "precision": float(
            precision_score(
                y_true,
                predictions,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y_true,
                predictions,
                zero_division=0
            )
        ),

        "f1_score": float(
            f1_score(
                y_true,
                predictions,
                zero_division=0
            )
        ),

        "confusion_matrix": matrix.tolist(),

        "true_negatives": int(matrix[0][0]),

        "false_positives": int(matrix[0][1]),

        "false_negatives": int(matrix[1][0]),

        "true_positives": int(matrix[1][1])

    }


# ==================================================
# 6. TUNE ONE MODEL
# ==================================================

def tune_model(source):

    print(f"\n{'=' * 50}")
    print(f"TUNING {source.upper()} MODEL")
    print(f"{'=' * 50}")

    config = CONFIG[source]

    # Load validation dataset
    df = load_validation_data(source)

    y_true = df["actual_label"].to_numpy()

    # Load trained model and extract features
    artifact, features = prepare_validation_features(
        source,
        df
    )

    model = artifact["model"]

    # Get anomaly scores
    scores = model.decision_function(features)

    # Find best threshold
    best_result = find_best_threshold(
        y_true,
        scores
    )

    threshold = best_result["threshold"]

    predictions = best_result["predictions"]

    # Calculate final validation metrics
    metrics = calculate_metrics(
        y_true,
        predictions
    )

    # Save threshold in model artifact
    artifact["threshold"] = threshold

    artifact["threshold_metadata"] = {

        "method": "validation_f1_optimization",

        "validation_samples": len(df),

        "objective": "maximize_f1_score",

        "metrics": metrics

    }

    joblib.dump(
        artifact,
        config["model"]
    )

    # Prepare report
    result = {

        "model": source,

        "validation_samples": len(df),

        "selected_threshold": threshold,

        "metrics": metrics

    }

    print("\nSelected threshold:", threshold)

    print("\nValidation metrics:")

    for name, value in metrics.items():
        print(f"{name}: {value}")

    print("\nThreshold saved to:", config["model"])

    return result


# ==================================================
# 7. RUN ALL AVAILABLE MODELS
# ==================================================

def tune_all_models():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    results = {}

    for source, config in CONFIG.items():

        if not config["validation"].exists():

            print(
                f"\nSkipping {source.upper()}: "
                "labelled validation dataset not found."
            )

            results[source] = {
                "status": "skipped",
                "reason": "Labelled validation dataset not found"
            }

            continue

        try:

            results[source] = {
                "status": "success",
                **tune_model(source)
            }

        except Exception as error:

            print(
                f"\n{source.upper()} tuning failed:",
                error
            )

            results[source] = {
                "status": "error",
                "message": str(error)
            }

    report_path = (
        REPORT_DIR / "threshold_tuning_report.json"
    )

    with open(report_path, "w", encoding="utf-8") as file:

        json.dump(
            results,
            file,
            indent=4
        )

    print("\n========================================")
    print("THRESHOLD TUNING COMPLETED")
    print("========================================")

    print("Report saved at:", report_path)

    return results


# ==================================================
# 8. MAIN
# ==================================================

if __name__ == "__main__":

    tune_all_models()
