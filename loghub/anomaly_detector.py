
def detect_anomalies(logs):
    ''' Identify suspicious log entries '''
    anomalies = []

    for log in logs:
        if  log["level"].upper() in ("ERROR","CRITICAL"): # CLASSIFY LOGS USING SEVEERITY 1ST 2 CASE ONLY 
            anomalies.append({
                "line_number":log["line_number"],
                "timestamp": log["timestamp"],
                "level": log["level"],
                "message": log["message"],
                "reason": "Error-level log detected"
            })

    return anomalies

def detect_repeated_error(logs):
    error_counts = {}
    repeated_error = {}

    #step 1 count errors
    for log in logs:
        if log["level"].upper() == "ERROR":
            message = log["message"]
            line_number = log["line_number"]

            if message in error_counts:
                error_counts[message]["count"] +=1 # adding 1 to count if exixits
                error_counts[message]["line_numbers"].append(line_number)
            else:
                error_counts[message] = {
                    "count":1,
                    "line_numbers" : [line_number]
                }

    #identify repeted error 
    for message  in error_counts.keys():
        if error_counts[message]["count"] >= 3:
            repeated_error[message] = error_counts[message] # copies the nested error dict 

    return repeated_error

'''for testing repeted_error working'''

# if __name__ == "__main__":
#     sample_logs = [
#         {"level": "ERROR", "message": "Database timeout", "line_number": 2},
#         {"level": "INFO", "message": "Server started", "line_number": 3},
#         {"level": "ERROR", "message": "Database timeout", "line_number": 4},
#         {"level": "ERROR", "message": "Payment failed", "line_number": 5},
#         {"level": "ERROR", "message": "Database timeout", "line_number": 7}
#     ]

#     repeated = detect_repeated_error(sample_logs)

#     print("Repeated errors:")
#     print(repeated)