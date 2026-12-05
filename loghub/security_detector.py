
import re


# --------------------------------------------------
# Security detection rules
# --------------------------------------------------

SECURITY_RULES = [
    {
        "event_type": "SQL Injection Attempt",
        "severity": "HIGH",
        "patterns": [
            r"sql\s+injection",
            r"union\s+select",
            r"or\s+1\s*=\s*1",
            r"drop\s+table",
            r"select\s+.*\s+from\s+",
            r"insert\s+into\s+",
            r"delete\s+from\s+",
        ],
        "reason": "Possible SQL injection pattern detected.",
        "recommendation": (
            "Inspect the request and application database logs. "
            "Check whether the input reached a database query."
        ),
    },

    {
        "event_type": "Path Traversal Attempt",
        "severity": "HIGH",
        "patterns": [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e",
            r"%252e",
            r"\.\.%2f",
            r"\.\.%5c",
        ],
        "reason": "Possible path traversal pattern detected.",
        "recommendation": (
            "Inspect the requested path and verify that the application "
            "prevents access outside its permitted directories."
        ),
    },

    {
        "event_type": "Command Execution Probe",
        "severity": "HIGH",
        "patterns": [
            r"cmd\.exe",
            r"/bin/sh",
            r"/bin/bash",
            r"powershell",
            r"system\s*\(",
            r"exec\s*\(",
            r"shell_exec\s*\(",
        ],
        "reason": "Possible command execution pattern detected.",
        "recommendation": (
            "Inspect the request for command-injection attempts and "
            "review whether any command was executed by the application."
        ),
    },

    {
        "event_type": "Unauthorized Access",
        "severity": "HIGH",
        "patterns": [
            r"unauthorized",
            r"access\s+denied",
            r"authentication\s+failed",
            r"permission\s+denied",
        ],
        "reason": "Access or authentication failure detected.",
        "recommendation": (
            "Review the access attempt and verify the user's "
            "permissions and authorization."
        ),
    },

    {
        "event_type": "Failed Login",
        "severity": "MEDIUM",
        "patterns": [
            r"failed\s+login",
            r"login\s+failed",
            r"authentication\s+failure",
            r"invalid\s+password",
            r"invalid\s+credentials",
        ],
        "reason": "Failed authentication attempt detected.",
        "recommendation": (
            "Review authentication logs and check for repeated "
            "failed login attempts from the same source."
        ),
    },

    {
        "event_type": "Directory Listing Denied",
        "severity": "LOW",
        "patterns": [
            r"directory\s+index\s+forbidden\s+by\s+rule",
            r"directory\s+index\s+forbidden",
        ],
        "reason": (
            "Apache denied directory listing. This may be normal "
            "server configuration behavior."
        ),
        "recommendation": (
            "Directory listing was blocked by Apache configuration. "
            "Verify that this behavior is intended."
        ),
    },
]


# --------------------------------------------------
# Security detection function
# --------------------------------------------------

def detect_security_events(logs):

    security_findings = []

    for log in logs:

        message = str(log.get("message", ""))

        if not message:
            continue

        message_lower = message.lower()

        # Check each security rule
        for rule in SECURITY_RULES:

            matched_patterns = []

            for pattern in rule["patterns"]:

                if re.search(pattern, message_lower, re.IGNORECASE):
                    matched_patterns.append(pattern)

            # If this rule matched, create a finding
            if matched_patterns:

                finding = {
                    "event_type": rule["event_type"],
                    "severity": rule["severity"],

                    "source_file": log.get(
                        "source_file",
                        "unknown"
                    ),

                    "line_number": log.get(
                        "line_number",
                        "unknown"
                    ),

                    "timestamp": log.get(
                        "timestamp",
                        "unknown"
                    ),

                    "level": log.get(
                        "level",
                        "UNKNOWN"
                    ),

                    "message": message,

                    "detection_source": "SECURITY_RULE",

                    "has_security_signal": True,

                    "matched_patterns": matched_patterns,

                    "reason": rule["reason"],

                    "recommendation": rule["recommendation"],
                }

                security_findings.append(finding)

                # Stop after the first matching rule for this log.
                # This prevents one log entry from creating multiple
                # duplicate security findings.
                break

    return security_findings


# --------------------------------------------------
# Direct testing
# --------------------------------------------------

if __name__ == "__main__":

    sample_logs = [
        {
            "source_file": "sample.log",
            "line_number": 1,
            "timestamp": "2026-11-30T10:00:00",
            "level": "ERROR",
            "message": "SQL injection attempt detected: UNION SELECT",
        },

        {
            "source_file": "sample.log",
            "line_number": 2,
            "timestamp": "2026-11-30T10:01:00",
            "level": "ERROR",
            "message": "Directory index forbidden by rule: /var/www/html/",
        },

        {
            "source_file": "sample.log",
            "line_number": 3,
            "timestamp": "2026-11-30T10:02:00",
            "level": "WARNING",
            "message": "Failed login attempt",
        },

        {
            "source_file": "sample.log",
            "line_number": 4,
            "timestamp": "2026-11-30T10:03:00",
            "level": "ERROR",
            "message": "Request contains ../etc/passwd",
        },
    ]

    findings = detect_security_events(sample_logs)

    print("\n========== SECURITY DETECTOR TEST ==========")

    if findings:

        for index, finding in enumerate(findings, start=1):

            print(f"\nSecurity Event #{index}")
            print("Event Type:", finding["event_type"])
            print("Severity:", finding["severity"])
            print(
                "Location:",
                f"{finding['source_file']}:{finding['line_number']}"
            )
            print("Message:", finding["message"])
            print("Matched Patterns:", finding["matched_patterns"])
            print("Reason:", finding["reason"])
            print("Recommended Action:", finding["recommendation"])

    else:
        print("No security findings detected.")
