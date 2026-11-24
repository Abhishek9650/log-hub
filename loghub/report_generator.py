
def generate_unified_report(rule_report, ml_result):

    # Create a copy so we don't modify the original rule report
    unified_report = {
        line_number: {
            **details,
            "reasons": details["reasons"].copy(),
            "sources": ["RULE"]
        }
        for line_number, details in rule_report.items()
    }

    # Merge ML findings
    if ml_result["status"] == "success":

        for anomaly in ml_result["anomalies"]:

            line_number = anomaly["line_number"]

            if line_number in unified_report:

                details = unified_report[line_number]

                if "ML" not in details["sources"]:
                    details["sources"].append("ML")

                reason = (
                    "Unusual log pattern detected by Isolation Forest"
                )

                if reason not in details["reasons"]:
                    details["reasons"].append(reason)

            else:

                unified_report[line_number] = {
                    "timestamp": anomaly["timestamp"],
                    "level": anomaly["level"],
                    "message": anomaly["message"],
                    "reasons": [
                        "Unusual log pattern detected by Isolation Forest"
                    ],
                    "sources": ["ML"]
                }

            unified_report[line_number]["ml_score"] = (
                anomaly["anomaly_score"]
            )

    return unified_report
