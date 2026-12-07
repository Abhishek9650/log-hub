import os
import sys
import uuid
from datetime import datetime,date , timedelta, timezone
from functools import wraps
from pathlib import Path
import jwt
from bson import ObjectId
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from pymongo import MongoClient, DESCENDING
from pymongo.errors import PyMongoError
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import io
import json
from xml.sax.saxutils import escape
from flask import send_file
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)
from pdf_report_generator import generate_report_pdf

# --------------------------------------------------
# Environment and project paths
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[1]
load_dotenv(BASE_DIR / ".env")
load_dotenv(Path(__file__).resolve().parent / ".env")

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from loghub.parser import process_logs
from loghub.analysis_service import analyze_logs
from loghub.report_generator import get_report_summary


# --------------------------------------------------
# Flask configuration
# --------------------------------------------------

app = Flask(__name__)

frontend_origins = os.getenv(
    "FRONTEND_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173"
).split(",")

CORS(
    app,
    resources={r"/api/*": {"origins": [item.strip() for item in frontend_origins]}},
    supports_credentials=False
)

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
MONGODB_URI = os.getenv("MONGODB_URI")
DATABASE_NAME = os.getenv("MONGODB_DATABASE", "loghub")

if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY is missing. Add it to your .env file.")

if not MONGODB_URI:
    raise RuntimeError("MONGODB_URI is missing. Add your MongoDB Atlas URI to .env.")

UPLOAD_FOLDER = Path(__file__).resolve().parent / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = int(
    os.getenv("MAX_UPLOAD_MB", "25")
) * 1024 * 1024

mongo_client = MongoClient(
    MONGODB_URI,
    serverSelectionTimeoutMS=8000,
    tz_aware=True
)
database = mongo_client[DATABASE_NAME]

users_collection = database["users"]
reports_collection = database["reports"]
uploads_collection = database["uploads"]

users_collection.create_index("email", unique=True)
reports_collection.create_index([("user_id", 1), ("created_at", DESCENDING)])
uploads_collection.create_index([("user_id", 1), ("filename", 1)], unique=True)


# --------------------------------------------------
# Helpers
# --------------------------------------------------

def serialize_document(document):
    """Recursively convert MongoDB documents into JSON-safe values."""

    if isinstance(document, ObjectId):
        return str(document)

    if isinstance(document, (datetime, date)):
        return document.isoformat()

    if isinstance(document, dict):
        return {
            str(key): serialize_document(value)
            for key, value in document.items()
        }

    if isinstance(document, list):
        return [
            serialize_document(item)
            for item in document
        ]

    return document


def json_safe(value):
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    return value


def create_token(user):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["_id"]),
        "email": user["email"],
        "iat": now,
        "exp": now + timedelta(hours=int(os.getenv("JWT_EXPIRY_HOURS", "24")))
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def token_required(handler):
    @wraps(handler)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")

        if scheme.lower() != "bearer" or not token:
            return jsonify({
                "status": "error",
                "message": "Authentication token is required."
            }), 401

        try:
            payload = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=["HS256"]
            )
            user_id = ObjectId(payload["sub"])
            user = users_collection.find_one({"_id": user_id})

            if not user:
                return jsonify({
                    "status": "error",
                    "message": "User account was not found."
                }), 401

            request.current_user = user

        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError, ValueError):
            return jsonify({
                "status": "error",
                "message": "Your session is invalid or has expired. Please log in again."
            }), 401

        return handler(*args, **kwargs)

    return wrapper


def report_summary(analysis, anomaly_report):
    try:
        summary = get_report_summary(anomaly_report)
    except Exception:
        summary = {
            "total_anomalies": len(anomaly_report),
            "level_counts": {},
            "detection_source_counts": {},
            "source_file_counts": {},
            "security_alerts": 0
        }

    return summary


def safe_report_filename(report_id):
    return f"loghub-report-{report_id}.json"


# --------------------------------------------------
# Health
# --------------------------------------------------

@app.route("/api/health", methods=["GET"])
def health_check():
    try:
        mongo_client.admin.command("ping")
        database_status = "connected"
    except PyMongoError:
        database_status = "unavailable"

    return jsonify({
        "status": "success",
        "message": "LogHub backend is running",
        "database": database_status
    })


# --------------------------------------------------
# Authentication
# --------------------------------------------------

@app.route("/api/auth/signup", methods=["POST"])
def signup():
    data = request.get_json(silent=True) or {}

    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not name or not email or not password:
        return jsonify({
            "status": "error",
            "message": "Name, email and password are required."
        }), 400

    if len(name) > 100 or len(email) > 254:
        return jsonify({
            "status": "error",
            "message": "Name or email is too long."
        }), 400

    if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
        return jsonify({
            "status": "error",
            "message": "Please provide a valid email address."
        }), 400

    if len(password) < 8:
        return jsonify({
            "status": "error",
            "message": "Password must contain at least 8 characters."
        }), 400

    user = {
        "name": name,
        "email": email,
        "password_hash": generate_password_hash(password),
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
        "is_active": True
    }

    try:
        inserted = users_collection.insert_one(user)
    except Exception as error:
        if error.__class__.__name__ == "DuplicateKeyError":
            return jsonify({
                "status": "error",
                "message": "An account with this email already exists."
            }), 409
        app.logger.exception("Signup failed")
        return jsonify({
            "status": "error",
            "message": "Could not create your account."
        }), 500

    user["_id"] = inserted.inserted_id

    return jsonify({
        "status": "success",
        "message": "Account created successfully.",
        "token": create_token(user),
        "user": {
            "id": str(user["_id"]),
            "name": user["name"],
            "email": user["email"]
        }
    }), 201



@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "status": "error",
            "message": "Email and password are required."
        }), 400

    # Find user
    user = users_collection.find_one({"email": email})

    if not user:
        return jsonify({
            "status": "error",
            "message": "No account exists with this email. Please sign up first."
        }), 404

    # Verify password (supports both field names)
    stored_password = user.get("password_hash") or user.get("password")

    if not stored_password or not check_password_hash(
        stored_password, password
    ):
        return jsonify({
            "status": "error",
            "message": "Incorrect password. Please try again."
        }), 401

    # Generate JWT
    token = jwt.encode(
        {
            "user_id": str(user["_id"]),
            "exp": datetime.now(timezone.utc) + timedelta(hours=24)
        },
        JWT_SECRET,
        algorithm="HS256"
    )

    # Prepare user response
    user_data = {
        "_id": str(user["_id"]),
        "name": user.get("name", ""),
        "email": user.get("email", "")
    }

    # Successful login response
    return jsonify({
        "status": "success",
        "message": "Login successful.",
        "token": token,
        "user": user_data
    }), 200

@app.route("/api/auth/me", methods=["GET"])
@token_required
def get_current_user():
    user = request.current_user

    return jsonify({
        "status": "success",
        "user": {
            "id": str(user["_id"]),
            "name": user["name"],
            "email": user["email"]
        }
    })


# --------------------------------------------------
# Upload logs (authenticated and user-scoped)
# --------------------------------------------------

@app.route("/api/logs/upload", methods=["POST"])
@token_required
def upload_log():
    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "No file was provided."
        }), 400

    uploaded_file = request.files["file"]

    if not uploaded_file.filename:
        return jsonify({
            "status": "error",
            "message": "No file selected."
        }), 400

    original_name = secure_filename(uploaded_file.filename)

    if not original_name:
        return jsonify({
            "status": "error",
            "message": "Invalid filename."
        }), 400

    # Unique physical filename prevents users overwriting each other's uploads.
    stored_filename = f"{uuid.uuid4().hex}_{original_name}"
    file_path = UPLOAD_FOLDER / stored_filename
    uploaded_file.save(file_path)

    upload_record = {
        "user_id": request.current_user["_id"],
        "filename": stored_filename,
        "original_filename": original_name,
        "size_bytes": file_path.stat().st_size,
        "created_at": datetime.now(timezone.utc),
        "status": "uploaded"
    }

    uploads_collection.insert_one(upload_record)

    return jsonify({
        "status": "success",
        "message": "File uploaded successfully.",
        "filename": stored_filename,
        "original_filename": original_name,
        "size_bytes": upload_record["size_bytes"]
    }), 201


# --------------------------------------------------
# Analyze and persist report
# --------------------------------------------------

@app.route("/api/logs/analyze", methods=["POST"])
@token_required
def analyze_uploaded_logs():
    data = request.get_json(silent=True) or {}
    filename = secure_filename(str(data.get("filename", "")))

    if not filename:
        return jsonify({
            "status": "error",
            "message": "Filename is required."
        }), 400

    upload_record = uploads_collection.find_one({
        "user_id": request.current_user["_id"],
        "filename": filename
    })

    if not upload_record:
        return jsonify({
            "status": "error",
            "message": "Uploaded file was not found for this account."
        }), 404

    file_path = UPLOAD_FOLDER / filename

    if not file_path.is_file():
        return jsonify({
            "status": "error",
            "message": "Uploaded file is no longer available."
        }), 404

    try:
        with file_path.open(
            "r",
            encoding="utf-8",
            errors="replace"
        ) as log_file:
            raw_logs = log_file.readlines()

        results, invalid_logs = process_logs(raw_logs)

        for log in results:
            log["source_file"] = upload_record["original_filename"]

        analysis = analyze_logs(results, run_llm=False)

        anomaly_report = analysis.get("unified_report", {})
        security_findings = analysis.get("security_findings", [])
        ml_result = analysis.get("ml_result", {})
        llm_results = analysis.get("llm_results", {})
        llm_errors = analysis.get("llm_errors", [])

        level_counts = {}
        for log in results:
            level = str(log.get("level", "UNKNOWN")).upper()
            level_counts[level] = level_counts.get(level, 0) + 1

        llm_findings = [
            {
                "anomaly_key": anomaly_key,
                "llm_analysis": llm_analysis
            }
            for anomaly_key, llm_analysis in llm_results.items()
        ]

        summary = {
            "total_logs": len(raw_logs),
            "valid_logs": len(results),
            "invalid_logs": len(invalid_logs),
            "total_anomalies": len(anomaly_report),
            "security_alerts": len(security_findings),
            "level_counts": level_counts,
            "ml_anomalies": ml_result.get("anomalies_detected", 0),
            "llm_candidates": analysis.get("llm_candidates_count", 0),
            "llm_analyzed": len(llm_results),
            "llm_errors": len(llm_errors)
        }

        generated_summary = report_summary(analysis, anomaly_report)

        report_document = {
            "user_id": request.current_user["_id"],
            "filename": upload_record["original_filename"],
            "created_at": datetime.now(timezone.utc),
            "summary": summary,
            "criticality_summary": generated_summary,
            "anomalies": list(anomaly_report.values()),
            "security_findings": security_findings,
            "ml_result": ml_result,
            "llm_findings": llm_findings,
            "llm_errors": llm_errors,
            "invalid_logs": invalid_logs
        }

        inserted = reports_collection.insert_one(report_document)
        report_id = str(inserted.inserted_id)

        uploads_collection.update_one(
            {"_id": upload_record["_id"]},
            {
                "$set": {
                    "status": "analyzed",
                    "last_report_id": inserted.inserted_id,
                    "analyzed_at": datetime.now(timezone.utc)
                }
            }
        )

        response_data = json_safe(report_document)
        response_data["report_id"] = report_id
        response_data["status"] = "success"

        return jsonify(response_data), 201

    except Exception:
        app.logger.exception("LogHub analysis failed")
        return jsonify({
            "status": "error",
            "message": "Log analysis failed. Check the backend logs for details."
        }), 500


# --------------------------------------------------
# User's saved reports
# --------------------------------------------------

@app.route("/api/reports", methods=["GET"])
@token_required
def list_reports():
    cursor = reports_collection.find(
        {"user_id": request.current_user["_id"]},
        {
            "filename": 1,
            "created_at": 1,
            "summary": 1,
            "criticality_summary": 1
        }
    ).sort("created_at", DESCENDING)

    reports = []
    for document in cursor:
        item = serialize_document(document)
        item["created_at"] = json_safe(item.get("created_at"))
        reports.append(item)

    return jsonify({
        "status": "success",
        "reports": reports
    })


@app.route("/api/reports/<report_id>", methods=["GET"])
@token_required
def get_report(report_id):
    if not ObjectId.is_valid(report_id):
        return jsonify({
            "status": "error",
            "message": "Invalid report ID."
        }), 400

    report = reports_collection.find_one({
        "_id": ObjectId(report_id),
        "user_id": request.current_user["_id"]
    })

    if not report:
        return jsonify({
            "status": "error",
            "message": "Report not found."
        }), 404

    return jsonify({
        "status": "success",
        "report": json_safe(serialize_document(report))
    })



@app.route(
    "/api/reports/<report_id>/download/pdf",
    methods=["GET"]
)
@token_required
def download_report_pdf(report_id):

    if not ObjectId.is_valid(report_id):
        return jsonify({
            "status": "error",
            "message": "Invalid report ID."
        }), 400

    report = reports_collection.find_one({
        "_id": ObjectId(report_id),
        "user_id": request.current_user["_id"]
    })

    if not report:
        return jsonify({
            "status": "error",
            "message": "Report not found."
        }), 404

    try:
        buffer = generate_report_pdf(report)

        return send_file(
            buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"LogHub_Report_{report_id}.pdf"
        )

    except Exception:
        app.logger.exception("PDF report generation failed")

        return jsonify({
            "status": "error",
            "message": "Unable to generate PDF report."
        }), 500

    except Exception:
        app.logger.exception("PDF report generation failed")

        return jsonify({
            "status": "error",
            "message": "Unable to generate PDF report."
        }), 500


# --------------------------------------------------
# Error handlers
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({
        "status": "error",
        "message": "File is too large. Maximum upload size is configured by MAX_UPLOAD_MB."
    }), 413


@app.errorhandler( PyMongoError )
def mongo_error(_error):
    app.logger.exception("MongoDB operation failed")
    return jsonify({
        "status": "error",
        "message": "Database operation failed."
    }), 503


if __name__ == "__main__":
    app.run(
        host=os.getenv("FLASK_HOST", "127.0.0.1"),
        port=int(os.getenv("FLASK_PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "true").lower() == "true"
    )
