
import json
import pandas as pd

from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from loghub.ml.model_registry import predict_logs
from loghub.anomaly_detector import generate_anomaly_report


# ==================================================
# 1. PATHS
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "bgl_test.csv"
)

REPORT_DIR = PROJECT_ROOT / "data" / "reports"

PREDICTIONS_PATH = (
    REPORT_DIR / "bgl_final_test_predictions.csv"
)

METRICS_PATH = (
    REPORT_DIR / "bgl_final_test_metrics.json"
)


# ==================================================
# 2. LOAD TEST DATA
# ==================================================

def load_evaluation_data():

    if not DATASET_PATH.exists():

        raise FileNotFoundError(
            f"Test dataset not found: {DATASET_PATH}"
        )

    df = pd.read_csv(DATASET_PATH)

    required_columns = [
        "timestamp",
        "level",
        "message",
        "line_number",
        "actual_label"
    ]

    missing = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing:

        raise ValueError(
            f"Missing required columns: {missing}"
        )

    df = df.dropna(
        subset=["message", "actual_label"]
    ).copy()

    df["actual_label"] = df["actual_label"].astype(int)

    if not set(df["actual_label"].unique()).issubset({0, 1}):

        raise ValueError(
            "actual_label must contain only 0 and 1."
        )

    if len(df) == 0:

        raise ValueError(
            "The test dataset contains no valid records."
        )

    if len(df["actual_label"].unique()) < 2:

        raise ValueError(
            "The test dataset must contain both normal "
            "and anomalous records."
        )

    # Preserve original severity values.
    # Do not convert FATAL to CRITICAL because the
    # BGL model was trained using the original BGL levels.

    if "source_file" not in df.columns:

        df["source_file"] = "BGL"

    else:

        df["source_file"] = df["source_file"].fillna("BGL")

    logs = df.to_dict(orient="records")

    return df, logs


# ==================================================
# 3. CALCULATE METRICS
# ==================================================

def calculate_metrics(y_true, y_pred):

    return {

        "accuracy": round(
            accuracy_score(y_true, y_pred), 4
        ),

        "precision": round(
            precision_score(
                y_true,
                y_pred,
                zero_division=0
            ), 4
        ),

        "recall": round(
            recall_score(
                y_true,
                y_pred,
                zero_division=0
            ), 4
        ),

        "f1_score": round(
            f1_score(
                y_true,
                y_pred,
                zero_division=0
            ), 4
        ),

        "confusion_matrix": confusion_matrix(
            y_true,
            y_pred,
            labels=[0, 1]
        ).tolist(),

        "classification_report": classification_report(
            y_true,
            y_pred,
            labels=[0, 1],
            target_names=["Normal", "Anomaly"],
            output_dict=True,
            zero_division=0
        )

    }


# ==================================================
# 4. EVALUATE ML MODEL
# ==================================================

def evaluate_ml(logs):

    result = predict_logs(
        logs,
        source="bgl"
    )

    predictions = result["predictions"]

    return {

        "predictions": predictions,

        "scores": result["scores"],

        "threshold": result["threshold"],

        "source": result["source"],

        "anomalies_detected": result["anomalies_detected"]

    }


# ==================================================
# 5. EVALUATE RULE-BASED DETECTOR
# ==================================================

def evaluate_rules(logs):

    anomaly_report, volume_finding = (
        generate_anomaly_report(logs)
    )

    predicted_anomalies = set(
        anomaly_report.keys()
    )

    predictions = []

    for log in logs:

        anomaly_key = (
            f"{log.get('source_file', 'unknown')}:"
            f"{log.get('line_number')}"
        )

        predictions.append(
            1 if anomaly_key in predicted_anomalies else 0
        )

    return predictions


# ==================================================
# 6. RUN FINAL EVALUATION
# ==================================================

def run_evaluation():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # ----------------------------------------------
    # Load unseen test dataset
    # ----------------------------------------------

    df, logs = load_evaluation_data()

    y_true = df["actual_label"].tolist()

    print("\n===================================")
    print("       BGL FINAL TEST EVALUATION")
    print("===================================")

    print("\nTotal test logs:", len(logs))

    print("Normal logs:", y_true.count(0))

    print("Anomalous logs:", y_true.count(1))

    # ----------------------------------------------
    # ML evaluation
    # ----------------------------------------------

    ml_result = evaluate_ml(logs)

    ml_predictions = ml_result["predictions"]

    ml_metrics = calculate_metrics(
        y_true,
        ml_predictions
    )

    # ----------------------------------------------
    # Rule-based evaluation
    # ----------------------------------------------

    rule_predictions = evaluate_rules(logs)

    rule_metrics = calculate_metrics(
        y_true,
        rule_predictions
    )

    # ----------------------------------------------
    # Combined results
    # ----------------------------------------------

    comparison = {

        "dataset": "BGL unseen test dataset",

        "evaluation_type": "Final test evaluation",

        "total_logs": len(logs),

        "label_definition": {
            "0": "Non-alert",
            "1": "Alert"
        },

        "model_information": {

            "model_source": ml_result["source"],

            "threshold": ml_result["threshold"],

            "threshold_tuned_on": "BGL validation dataset"

        },

        "ml_evaluation": ml_metrics,

        "rule_evaluation": rule_metrics

    }

    # ----------------------------------------------
    # Display ML results
    # ----------------------------------------------

    print("\n========== ML RESULTS ==========")

    print("Model:", ml_result["source"])

    print("Threshold:", ml_result["threshold"])

    print(
        "Anomalies detected:",
        ml_result["anomalies_detected"]
    )

    for metric, value in ml_metrics.items():

        if metric != "classification_report":

            print(f"{metric}: {value}")

    # ----------------------------------------------
    # Display rule-based results
    # ----------------------------------------------

    print("\n========== RULE-BASED RESULTS ==========")

    for metric, value in rule_metrics.items():

        if metric != "classification_report":

            print(f"{metric}: {value}")

    # ----------------------------------------------
    # Save individual predictions
    # ----------------------------------------------

    df["ml_prediction"] = ml_predictions

    df["ml_anomaly_score"] = ml_result["scores"]

    df["rule_prediction"] = rule_predictions

    df.to_csv(
        PREDICTIONS_PATH,
        index=False
    )

    # ----------------------------------------------
    # Save metrics
    # ----------------------------------------------

    with open(
        METRICS_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            comparison,
            file,
            indent=4
        )

    # ----------------------------------------------
    # Completion
    # ----------------------------------------------

    print("\n===================================")

    print("FINAL EVALUATION COMPLETED")

    print("===================================")

    print("\nPredictions saved:")
    print(PREDICTIONS_PATH)

    print("\nMetrics saved:")
    print(METRICS_PATH)

    return comparison


# ==================================================
# 7. MAIN
# ==================================================

if __name__ == "__main__":

    run_evaluation()
