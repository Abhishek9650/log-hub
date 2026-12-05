
import joblib
from pathlib import Path

from .feature_extractors.apache_extractor import (
    FEATURE_NAMES as APACHE_FEATURE_NAMES,
    extract_apache_features
)

from .feature_extractors.bgl_extractor import (
    FEATURE_NAMES as BGL_FEATURE_NAMES,
    extract_bgl_features
)


# ==========================================
# 1. MODEL CONFIGURATION
# ==========================================

MODEL_DIR = Path(__file__).resolve().parent / "saved_model"

MODEL_CONFIG = {
    "apache": {
        "filename": "apache_model.joblib",
        "feature_names": APACHE_FEATURE_NAMES,
        "extractor": extract_apache_features
    },
    "bgl": {
        "filename": "bgl_model.joblib",
        "feature_names": BGL_FEATURE_NAMES,
        "extractor": extract_bgl_features
    }
}


# ==========================================
# 2. MODEL CACHE
# ==========================================

_MODEL_CACHE = {}


# ==========================================
# 3. DETECT LOG SOURCE
# ==========================================

def detect_log_source(logs, source=None):

    if source:
        normalized = str(source).strip().lower()

        if normalized in MODEL_CONFIG:
            return normalized

        if "bgl" in normalized:
            return "bgl"

        if "apache" in normalized or "linux" in normalized:
            return "apache"

        raise ValueError(
            f"Unsupported log source: {source}"
        )

    for log in logs:

        source_value = str(
            log.get("source_file")
            or log.get("source")
            or log.get("file_name")
            or ""
        ).lower()

        if "bgl" in source_value:
            return "bgl"

        # Structured BGL fields are another source indicator.
        if (
            "EventId" in log
            or "event_template" in log
            or "EventTemplate" in log
        ):
            return "bgl"

    # Default for existing Apache/Linux log pipeline.
    return "apache"


# ==========================================
# 4. LOAD MODEL ARTIFACT
# ==========================================

def load_model_artifact(source):

    if source not in MODEL_CONFIG:
        raise ValueError(
            f"Unknown model source: {source}"
        )

    if source in _MODEL_CACHE:
        return _MODEL_CACHE[source]

    config = MODEL_CONFIG[source]

    model_path = MODEL_DIR / config["filename"]

    if not model_path.exists():
        raise FileNotFoundError(
            f"Model not found: {model_path}"
        )

    artifact = joblib.load(model_path)

    required_keys = [
        "model",
        "feature_names",
        "statistics"
    ]

    for key in required_keys:

        if key not in artifact:
            raise ValueError(
                f"Invalid model artifact. Missing: {key}"
            )

    if artifact["feature_names"] != config["feature_names"]:
        raise ValueError(
            f"Feature configuration mismatch for {source}. "
            "Retrain the model using the current extractor."
        )

    _MODEL_CACHE[source] = artifact

    print(
        f"Loaded {source.upper()} model: {model_path}"
    )

    return artifact


# ==========================================
# 5. EXTRACT FEATURES
# ==========================================

def extract_source_features(logs, source):

    artifact = load_model_artifact(source)

    statistics = artifact["statistics"]

    extractor = MODEL_CONFIG[source]["extractor"]

    features = extractor(
        logs,
        statistics
    )

    if len(features) != len(logs):
        raise ValueError(
            "Feature count does not match log count."
        )

    return features, artifact


# ==========================================
# 6. PREDICT LOGS
# ==========================================


def predict_logs(logs, source=None):
    """
    Predict anomalies using the source-specific trained model.

    Prediction convention:
        1 = Anomaly
        0 = Normal

    Uses the threshold saved in the model artifact.
    If no threshold exists, defaults to 0.0.
    """

    if not logs:
        return {
            "source": source,
            "predictions": [],
            "scores": [],
            "features": [],
            "feature_names": [],
            "threshold": None,
            "total_logs": 0,
            "anomalies_detected": 0
        }

    # Identify the correct source-specific model
    selected_source = detect_log_source(
        logs,
        source
    )

    # Extract features using the selected model's extractor
    features, artifact = extract_source_features(
        logs,
        selected_source
    )

    model = artifact["model"]

    # Calculate anomaly scores
    scores = model.decision_function(features)

    # Use the threshold saved during validation tuning
    # Default threshold is 0.0 if the model has not been tuned
    threshold = float(
        artifact.get("threshold", 0.0)
    )

    # Lower decision scores indicate more anomalous records
    predictions = [
        1 if score < threshold else 0
        for score in scores
    ]

    return {
        "source": selected_source,
        "predictions": predictions,
        "scores": scores.tolist(),
        "features": features,
        "feature_names": artifact["feature_names"],
        "threshold": threshold,
        "total_logs": len(logs),
        "anomalies_detected": sum(predictions)
    }


# ==========================================
# 7. CLEAR MODEL CACHE
# ==========================================

def clear_model_cache():

    _MODEL_CACHE.clear()

    print("Model cache cleared.")
