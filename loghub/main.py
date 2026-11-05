from parser import read_logs , process_logs
from anomaly_detector import detect_anomalies , detect_repeated_error

if __name__ == "__main__" :
    logs = read_logs("data/sample_logs.log")

    '''parser valid , invalid logs'''

    results,invalid_logs = process_logs(logs)

    ''' anomaly detection'''

    anomalies = detect_anomalies(results)

    '''detect repeated_errors'''
    
    repeated_errors = detect_repeated_error(results)

    print(f"\nTotal valid log: {len(results)}")
    print(f"Total invalid logs: {len(invalid_logs)}")

    print("\nDetected anomalies:")
    for anomaly in anomalies:
            print(anomaly)
    
    print (f"\nTotal anomalies : {len(anomalies)}")

    print("\nRepeated errors:")

    for message, details in repeated_errors.items():
        print(f"Message: {message}")
        print(f"Count: {details['count']}")
        print(f"Line numbers: {details['line_numbers']}")