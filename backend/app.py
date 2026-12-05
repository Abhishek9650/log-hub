
import os
import sys

from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.utils import secure_filename


# Make the project root available to Python
BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)


# Import existing LogHub modules
from loghub.parser import process_logs
from loghub.analysis_service import analyze_logs


app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = os.path.join(
    os.path.dirname(__file__),
    "uploads"
)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "success",
        "message": "LogHub backend is running"
    })


@app.route("/api/logs/upload", methods=["POST"])
def upload_log():

    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "No file was provided"
        }), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({
            "status": "error",
            "message": "No file selected"
        }), 400

    filename = secure_filename(file.filename)

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    file.save(file_path)

    return jsonify({
        "status": "success",
        "message": "File uploaded successfully",
        "filename": filename,
        "size_bytes": os.path.getsize(file_path)
    })


@app.route("/api/logs/analyze", methods=["POST"])


def analyze_uploaded_logs():

    data = request.get_json(silent=True) or {}

    filename = secure_filename(
        data.get("filename", "")
    )

    if not filename:
        return jsonify({
            "status": "error",
            "message": "Filename is required"
        }), 400

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    if not os.path.isfile(file_path):
        return jsonify({
            "status": "error",
            "message": "Uploaded file not found"
        }), 404

    try:

        # -----------------------------------------
        # 1. Read uploaded file
        # -----------------------------------------

        with open(
            file_path,
            "r",
            encoding="utf-8",
            errors="replace"
        ) as file:

            raw_logs = file.readlines()

        # -----------------------------------------
        # 2. Parse uploaded logs
        # -----------------------------------------

        results, invalid_logs = process_logs(raw_logs)

        # Preserve uploaded filename
        for log in results:
            log["source_file"] = filename

        # -----------------------------------------
        # 3. Run LogHub analysis
        # -----------------------------------------

        analysis = analyze_logs(
            results,
            run_llm=False
        )

        anomaly_report = analysis.get(
            "unified_report", {}
        )

        security_findings = analysis.get(
            "security_findings", []
        )

        ml_result = analysis.get(
            "ml_result", {}
        )

        llm_results = analysis.get(
            "llm_results", {}
        )

        llm_errors = analysis.get(
            "llm_errors", []
        )

        # -----------------------------------------
        # 4. Count log levels
        # -----------------------------------------

        level_counts = {}

        for log in results:

            level = str(
                log.get("level", "UNKNOWN")
            ).upper()

            level_counts[level] = (
                level_counts.get(level, 0) + 1
            )

        # -----------------------------------------
        # 5. Prepare LLM analysis results
        # -----------------------------------------

        llm_findings = []

        for anomaly_key, llm_analysis in llm_results.items():

            llm_findings.append({
                "anomaly_key": anomaly_key,
                "llm_analysis": llm_analysis
            })

        # -----------------------------------------
        # 6. Prepare analysis summary
        # -----------------------------------------

        summary = {
            "total_logs": len(raw_logs),
            "valid_logs": len(results),
            "invalid_logs": len(invalid_logs),
            "total_anomalies": len(anomaly_report),
            "security_alerts": len(security_findings),
            "level_counts": level_counts,
            "ml_anomalies": ml_result.get(
                "anomalies_detected", 0
            ),
            "llm_candidates": analysis.get(
                "llm_candidates_count", 0
            ),
            "llm_analyzed": len(llm_results),
            "llm_errors": len(llm_errors)
        }

        # -----------------------------------------
        # 7. Prepare final API response
        # -----------------------------------------

        response_data = {

            "status": "success",

            "filename": filename,

            "summary": summary,

            "anomalies": list(
                anomaly_report.values()
            ),

            "security_findings": security_findings,

            "ml_result": ml_result,

            "llm_findings": llm_findings,

            "llm_errors": llm_errors,

            "invalid_logs": invalid_logs
        }

        return jsonify(response_data)

    except Exception as error:

        app.logger.exception(
            "LogHub analysis failed"
        )

        return jsonify({
            "status": "error",
            "message": "Log analysis failed.",
            "details": str(error)
        }), 500


    except Exception as error:
        app.logger.exception("Log analysis failed")

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
