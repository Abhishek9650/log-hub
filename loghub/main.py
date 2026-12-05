
from .parser import read_logs, process_logs
from .dataset_loader import load_dataset
from .batch_processor import process_batch
from .analysis_service import analyze_logs
from .ml.detector import run_ml_detection
from .report_generator import get_report_summary
from .security_detector import detect_security_events
import re
from collections import defaultdict

import json
import os


RUN_LLM = False


# 1. Generate summary and determine system health
def generate_summary(total_logs, results, invalid_logs, unified_report):

    critical_count = sum(
        1 for anomaly in unified_report.values()
        if anomaly["level"].upper() == "CRITICAL"
    )

    error_count = sum(
        1 for anomaly in unified_report.values()
        if anomaly["level"].upper() == "ERROR"
    )

    warning_count = sum(
        1 for anomaly in unified_report.values()
        if anomaly["level"].upper() == "WARNING"
    )

    if critical_count > 0:
        health_status = "CRITICAL"

    elif error_count > 0 or warning_count > 0:
        health_status = "WARNING"

    else:
        health_status = "HEALTHY"

    return {
        "total_logs": total_logs,
        "valid_logs": len(results),
        "invalid_logs": len(invalid_logs),
        "total_anomalies": len(unified_report),
        "health_status": health_status,
        "critical": critical_count,
        "errors": error_count,
        "warnings": warning_count
    }


# 2. Print dedicated security findings
def print_security_findings(
    security_findings,
    title="SECURITY FINDINGS"
):

    print(f"\n========== {title} ==========")

    if not security_findings:
        print("No security-related findings detected.")
        return

    print(f"Total security findings: {len(security_findings)}")

    for index, finding in enumerate(security_findings, start=1):

        print(f"\nSecurity Event #{index}")

        print(
            f"Event Type: "
            f"{finding.get('event_type', 'Security Event')}"
        )

        print(f"Severity: {finding.get('severity', 'UNKNOWN')}")

        print(
            f"Location: "
            f"{finding.get('source_file', 'unknown')}:"
            f"{finding.get('line_number', 'unknown')}"
        )

        print(f"Timestamp: {finding.get('timestamp', 'unknown')}")
        print(f"Log Level: {finding.get('level', 'UNKNOWN')}")
        print(f"Message: {finding.get('message', '')}")
        print(f"Reason: {finding.get('reason', '')}")

        matched_patterns = finding.get("matched_patterns", [])

        if matched_patterns:
            print(
                "Matched Patterns: "
                + ", ".join(matched_patterns)
            )

        print(
            "Recommended Action: "
            f"{finding.get('recommendation', 'Review the event.')}"
        )

# Group repeated security findings for terminal display
def print_grouped_security_findings(security_findings):

    print("\n========== GROUPED SECURITY ALERTS ==========")

    if not security_findings:
        print("No security-related findings detected.")
        return

    groups = defaultdict(list)

    for finding in security_findings:

        message = finding.get("message", "")

        # Extract client IP from Apache log messages
        ip_match = re.search(
            r"\[client\s+([\d.]+)\]",
            message,
            re.IGNORECASE
        )

        source_ip = ip_match.group(1) if ip_match else "unknown"

        # Extract the path after the colon, when available
        path_match = re.search(
            r"(?:File does not exist|Directory index forbidden by rule):\s*(.+)",
            message,
            re.IGNORECASE
        )

        path = path_match.group(1).strip() if path_match else message

        # Group by event type, file, IP, and path
        group_key = (
            finding.get("event_type", "Security Event"),
            finding.get("source_file", "unknown"),
            source_ip,
            path
        )

        groups[group_key].append(finding)

    print("Individual findings:", len(security_findings))
    print("Grouped alerts:", len(groups))

    for index, (group_key, findings) in enumerate(
        groups.items(),
        start=1
    ):

        event_type, source_file, source_ip, path = group_key

        timestamps = [
            finding.get("timestamp")
            for finding in findings
            if finding.get("timestamp")
            and finding.get("timestamp") != "unknown"
        ]

        timestamps.sort()

        line_numbers = [
            finding.get("line_number")
            for finding in findings
            if finding.get("line_number") is not None
        ]

        print(f"\nAlert Group #{index}")
        print("Event Type:", event_type)
        print("Severity:", findings[0].get("severity", "UNKNOWN"))
        print("Source File:", source_file)
        print("Source IP:", source_ip)
        print("Path / Message:", path)
        print("Occurrences:", len(findings))

        if line_numbers:
            print(
                "Line Range:",
                f"{min(line_numbers)} - {max(line_numbers)}"
            )

        if timestamps:
            print("First Seen:", timestamps[0])
            print("Last Seen:", timestamps[-1])

# 3. Main LogHub workflow
def main():

    # Process multiple log files
    results, invalid_logs = process_batch("data/batch")

    total_logs = len(results) + len(invalid_logs)

    print("\n========== BATCH PROCESSING SUMMARY ==========")
    print("Total logs processed:", total_logs)
    print("Valid logs:", len(results))
    print("Invalid logs:", len(invalid_logs))

    # Run reusable analysis service
    analysis = analyze_logs(results, run_llm=RUN_LLM)

    anomaly_report = analysis["anomaly_report"]
    volume_finding = analysis["volume_finding"]
    ml_result = analysis["ml_result"]

    security_findings = analysis.get("security_findings", [])

    llm_results = analysis["llm_results"]
    llm_errors = analysis["llm_errors"]

    unified_report = analysis["unified_report"]

    report_summary = get_report_summary(unified_report)

    print("\n========== UNIFIED REPORT SUMMARY ==========")
    print(f"Total anomalies: {report_summary['total_anomalies']}")
    print(f"By level: {report_summary['level_counts']}")
    print(
        f"By detection source: "
        f"{report_summary['detection_source_counts']}"
    )
    print(f"By log file: {report_summary['source_file_counts']}")
    print(
        f"Security-related alerts: "
        f"{report_summary['security_alerts']}"
    )

    # Dedicated security findings section
    print_security_findings(security_findings)

    # LLM investigation summary
    print("\n========== LLM INVESTIGATION ==========")

    if RUN_LLM:

        if llm_results:

            for anomaly_key, llm_analysis in llm_results.items():
                print(f"\n--- LLM Analysis: {anomaly_key} ---")
                print(llm_analysis)

        else:
            print("No LLM analysis results.")

        if llm_errors:

            print("\nLLM analysis errors:")

            for error in llm_errors:
                print(error)

    else:
        print(
            "LLM layer skipped. "
            "Rule-based and ML detection are still running."
        )

    # Generate summary
    summary = generate_summary(
        total_logs,
        results,
        invalid_logs,
        unified_report
    )

    print("\n========== SYSTEM HEALTH SUMMARY ==========")
    print("Health Status:", summary["health_status"])
    print("Critical:", summary["critical"])
    print("Errors:", summary["errors"])
    print("Warnings:", summary["warnings"])
    print("Total anomalies:", summary["total_anomalies"])

    # Print unified anomaly report
    print("\n========== UNIFIED ANOMALY REPORT ==========")

    if unified_report:

        for anomaly_key, details in sorted(unified_report.items()):

            print(f"\nAnomaly: {anomaly_key}")
            print(
                f"Source File: "
                f"{details.get('source_file', 'unknown')}"
            )
            print(
                f"Line Number: "
                f"{details.get('line_number', 'unknown')}"
            )
            print(f"Timestamp: {details.get('timestamp', 'unknown')}")
            print(f"Level: {details.get('level', 'UNKNOWN')}")
            print(f"Message: {details.get('message', '')}")

            print(
                f"Sources: "
                f"{', '.join(details.get('sources', []))}"
            )

            print(
                f"Reasons: "
                f"{', '.join(details.get('reasons', []))}"
            )

            if "ml_score" in details:
                print(f"ML Anomaly Score: {details['ml_score']}")

            if "recommendation" in details:
                print(f"Recommendation: {details['recommendation']}")

            if "llm_analysis" in details:
                print("\nLLM Analysis:")
                print(details["llm_analysis"])

    else:
        print("No anomalies detected.")

    # Error volume report
    print("\n========== ERROR VOLUME REPORT ==========")

    if volume_finding:
        print(volume_finding)

    else:
        print("No high error volume detected.")

    # ML detection summary
    print("\n========== ML DETECTION SUMMARY ==========")

    print("ML Status:", ml_result["status"])
    print("Total valid logs:", len(results))
    print("Total invalid logs:", len(invalid_logs))

    if ml_result["status"] == "success":

        print(
            "ML anomalies detected: "
            f"{ml_result['anomalies_detected']}"
        )

    else:
        print(ml_result["message"])

    # Invalid log summary
    print("\n========== INVALID LOG SUMMARY ==========")
    print("Invalid logs:", len(invalid_logs))

    # --------------------------------------------------
    # Apache dataset security test
    # --------------------------------------------------

    print("\n========== APACHE SECURITY TEST ==========")

    apache_logs, apache_invalid_logs = load_dataset(
        "data/raw/Apache.log",
        "apache"
    )

    print("Apache valid logs:", len(apache_logs))
    print("Apache invalid logs:", len(apache_invalid_logs))

    # Ensure Apache logs have a source filename
    for log in apache_logs:

        source_file = log.get("source_file")

        if not source_file or source_file.lower() == "unknown":
            log["source_file"] = "Apache.log"

    # Run rule-based security detection on Apache logs
    apache_security_findings = detect_security_events(apache_logs)

    print_grouped_security_findings(
        apache_security_findings
    )

    # Run ML detection on Apache logs
    print("\n========== APACHE ML DETECTION ==========")

    apache_ml_result = run_ml_detection(apache_logs)

    if apache_ml_result["status"] == "success":

        apache_anomalies = apache_ml_result["anomalies"]

        suspicious_apache_logs = [
            anomaly
            for anomaly in apache_anomalies
            if "cmd.exe" in anomaly.get("message", "").lower()
        ]

        if suspicious_apache_logs:

            print(
                "cmd.exe-related ML anomalies:",
                len(suspicious_apache_logs)
            )

            for anomaly in suspicious_apache_logs:

                print("\nSuspicious Apache log found:")
                print(anomaly)

        else:
            print("No cmd.exe-related anomalies found.")

        print(
            "Total Apache ML anomalies: "
            f"{apache_ml_result['anomalies_detected']}"
        )

    else:
        print(apache_ml_result["message"])

    # --------------------------------------------------
    # Save unified report
    # --------------------------------------------------

    report_directory = "data/reports"

    os.makedirs(report_directory, exist_ok=True)

    report_path = os.path.join(
        report_directory,
        "unified_report.json"
    )

    report_data = {
        "summary": summary,
        "anomalies": unified_report,
        "security_findings": security_findings,
        "apache_security_findings": apache_security_findings,
        "invalid_logs": invalid_logs,
        "apache_invalid_logs": apache_invalid_logs
    }

    with open(report_path, "w", encoding="utf-8") as report_file:

        json.dump(
            report_data,
            report_file,
            indent=4,
            ensure_ascii=False,
            default=str
        )

    print(f"\nReport saved to: {report_path}")

    print("\n========== LOG HUB ANALYSIS COMPLETE ==========")


# 4. Start the program
if __name__ == "__main__":
    main()
