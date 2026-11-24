
from parser import read_logs, process_logs
from anomaly_detector import generate_anomaly_report
from ml_detector import run_ml_detection
from report_generator import generate_unified_report


if __name__ == "__main__":

    # 1. Read logs
    logs = read_logs("data/sample_logs.log")

    # 2. Parse valid and invalid logs
    results, invalid_logs = process_logs(logs)

    # 3. Run rule-based anomaly detection
    anomaly_report, volume_finding = generate_anomaly_report(results)

    # 4. Run ML anomaly detection
    ml_result = run_ml_detection(results)

    # 5. Generate unified anomaly report
    unified_report = generate_unified_report(
        anomaly_report,
        ml_result
    )

    # 6. Print unified anomaly report
    print("\n========== UNIFIED ANOMALY REPORT ==========")

    for line_number, details in sorted(unified_report.items()):

        print(f"\nLine Number: {line_number}")
        print(f"Timestamp: {details['timestamp']}")
        print(f"Level: {details['level']}")
        print(f"Message: {details['message']}")
        print(f"Sources: {', '.join(details['sources'])}")
        print(f"Reasons: {', '.join(details['reasons'])}")

        if "ml_score" in details:
            print(f"ML Anomaly Score: {details['ml_score']}")

    # 7. Error volume report
    print("\n========== ERROR VOLUME REPORT ==========")

    if volume_finding:
        print(volume_finding)
    else:
        print("No high error volume detected.")

    # 8. ML detection summary
    print("\n========== ML DETECTION SUMMARY ==========")

    print("ML Status:", ml_result["status"])
    print("Total valid logs:", len(results))
    print("Total invalid logs:", len(invalid_logs))

    if ml_result["status"] == "success":
        print("ML anomalies detected:", ml_result["anomalies_detected"])
    else:
        print(ml_result["message"])

    # 9. Invalid log summary
    print("\n========== INVALID LOG SUMMARY ==========")

    print("Invalid logs:", len(invalid_logs))
