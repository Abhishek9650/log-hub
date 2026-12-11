# Log Hub

**An intelligent log monitoring and analysis platform.**

Log Hub is designed to help developers and system administrators monitor
server logs, analyse uploaded log files, identify unusual events, and
gain useful insights through a dashboard.

## Planned Features

-   **Real-time server log monitoring** --- Monitor log streams as new
    entries are generated.
-   **Batch log file upload and analysis** --- Upload log files and
    analyse their contents in batches.
-   **Regex-based common log detection** --- Use regular expressions to
    identify known and frequently occurring log patterns.
-   **Machine learning-based log analysis** --- Analyse unfamiliar
    patterns that are not covered by predefined rules.
-   **LLM-based analysis of complex logs** --- Investigate rare or
    complex log entries and provide additional context.
-   **Dashboard for log insights** --- Present detected events and
    analysis results in a central dashboard.

## Architecture

Log Hub uses a layered detection approach. Each layer is intended to
handle a different level of log complexity.

``` text
                 Incoming Server Logs
                          |
                          v
              +-----------------------+
              |      Regex Layer     |
              |  Common log patterns |
              +-----------------------+
                          |
               Unmatched / unfamiliar
                          |
                          v
              +-----------------------+
              |        ML Layer       |
              |  Unfamiliar patterns  |
              +-----------------------+
                          |
                Rare / complex cases
                          |
                          v
              +-----------------------+
              |       LLM Layer       |
              |  Complex log analysis |
              +-----------------------+
                          |
                          v
              +-----------------------+
              |     Log Insights      |
              |  Dashboard / Results  |
              +-----------------------+
```

### 1. Regex Layer

The first layer uses regular expressions to detect common and predefined
log patterns. This allows frequently occurring log entries to be
processed using lightweight, rule-based logic.

### 2. Machine Learning Layer

The machine learning layer analyses unfamiliar patterns that are not
identified by the regex layer. It provides an additional approach for
log entries that require pattern-based analysis.

### 3. LLM Layer

The LLM layer is intended for rare, complex, or difficult-to-interpret
log entries. It can provide explanations and additional context to
support investigation.

## Analysis Flow

1.  Server logs are received or uploaded.
2.  Common patterns are checked by the regex layer.
3.  Unmatched or unfamiliar entries are passed to the machine learning
    layer.
4.  Rare and complex cases are considered by the LLM layer.
5.  Analysis results are presented through the dashboard.

## Project Status

The features listed in this README describe the planned scope of Log
Hub. Implementation status may change as development progresses.

## Future Scope

-   Extend monitoring to continuous, real-time log streams.
-   Improve detection coverage for different log formats and sources.
-   Refine anomaly detection and complex-log analysis.
-   Enhance dashboard visualisations and investigation workflows.

------------------------------------------------------------------------

*Log Hub --- Turning system logs into useful insights.*
