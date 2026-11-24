
from loghub.ml_detector import run_ml_detection

sample_logs = [
    {
        "timestamp": f"2026-10-17 10:00:{i:02d}",
        "level": "INFO",
        "message": "User request completed successfully",
        "line_number": i + 1
    }
    for i in range(20)
]

# Add unusual logs
sample_logs.extend([
    {
        "timestamp": "2026-10-17 10:01:00",
        "level": "CRITICAL",
        "message": "SQL injection attack detected",
        "line_number": 21
    },
    {
        "timestamp": "2026-10-17 10:01:05",
        "level": "CRITICAL",
        "message": "Server resource exhausted",
        "line_number": 22
    }
])

result = run_ml_detection(sample_logs)

print("\nML ANOMALY REPORT")
print(result)
