
import { useEffect, useMemo, useState } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:5000";

function asArray(value) {
  if (Array.isArray(value)) {
    return value;
  }

  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => ({
      finding_id: key,
      ...(item && typeof item === "object" ? item : { message: String(item) }),
    }));
  }

  return [];
}

function displayValue(value, fallback = "Not available") {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (Array.isArray(value)) {
    return value.join(", ");
  }

  if (typeof value === "object") {
    return JSON.stringify(value);
  }

  return String(value);
}

function getLevelClass(level) {
  const normalized = String(level || "UNKNOWN").toLowerCase();

  if (normalized.includes("critical")) return "critical";
  if (normalized.includes("error")) return "error";
  if (normalized.includes("warning")) return "warning";
  if (normalized.includes("info")) return "info";

  return "unknown";
}

function App() {
  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploadStatus, setUploadStatus] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);

  const [analysis, setAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");

  const [showAllAnomalies, setShowAllAnomalies] = useState(false);
  const [showAllSecurity, setShowAllSecurity] = useState(false);
  const [showAllInvalid, setShowAllInvalid] = useState(false);

  useEffect(() => {
    fetch(`${API_URL}/api/health`)
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }

        return response.json();
      })
      .then((data) => {
        setBackendStatus(data.message || "Backend connected");
      })
      .catch(() => {
        setBackendStatus("Backend unavailable");
      });
  }, []);

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null;

    setSelectedFile(file);
    setUploadStatus("");
    setUploadResult(null);
    setAnalysis(null);
    setAnalysisError("");

    setShowAllAnomalies(false);
    setShowAllSecurity(false);
    setShowAllInvalid(false);
  }

  async function handleUpload() {
    if (!selectedFile) {
      setUploadStatus("Please select a log file first.");
      return;
    }

    const formData = new FormData();
    formData.append("file", selectedFile);

    setUploading(true);
    setUploadStatus("");
    setUploadResult(null);
    setAnalysis(null);
    setAnalysisError("");

    try {
      const response = await fetch(`${API_URL}/api/logs/upload`, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || "Upload failed");
      }

      setUploadResult(data);
      setUploadStatus("File uploaded successfully!");
    } catch (error) {
      setUploadStatus(error.message || "Could not upload file.");
    } finally {
      setUploading(false);
    }
  }

  async function handleAnalyze() {
    if (!uploadResult?.filename) {
      setAnalysisError("Upload a log file first.");
      return;
    }

    setAnalyzing(true);
    setAnalysisError("");
    setAnalysis(null);

    setShowAllAnomalies(false);
    setShowAllSecurity(false);
    setShowAllInvalid(false);

    try {
      const response = await fetch(`${API_URL}/api/logs/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          filename: uploadResult.filename,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || "Analysis failed");
      }

      setAnalysis(data);
    } catch (error) {
      setAnalysisError(error.message || "Could not analyze this file.");
    } finally {
      setAnalyzing(false);
    }
  }

  const summary = analysis?.summary || {};

  const anomalies = useMemo(
    () => asArray(analysis?.anomalies),
    [analysis]
  );

  const securityFindings = useMemo(
    () => asArray(analysis?.security_findings),
    [analysis]
  );

  const invalidLogs = useMemo(
    () => asArray(analysis?.invalid_logs),
    [analysis]
  );

  const logLevels = summary.level_counts || analysis?.log_levels || {};

  const visibleAnomalies = showAllAnomalies
    ? anomalies
    : anomalies.slice(0, 100);

  const visibleSecurityFindings = showAllSecurity
    ? securityFindings
    : securityFindings.slice(0, 100);

  const visibleInvalidLogs = showAllInvalid
    ? invalidLogs
    : invalidLogs.slice(0, 100);

  return (
    <div className="app">
      <header className="navbar">
        <div className="brand">
          <h1>LogHub</h1>
          <span className="brand-subtitle">Log Analysis Platform</span>
        </div>

        <span className="status">
          <span
            className={`status-dot ${
              backendStatus.toLowerCase().includes("unavailable")
                ? "offline"
                : "online"
            }`}
          />
          {backendStatus}
        </span>
      </header>

      <main className="dashboard">
        <section className="welcome">
          <p className="eyebrow">LOG ANALYSIS PLATFORM</p>
          <h2>Understand your logs.</h2>
          <p>
            Upload server logs, identify errors, detect unusual activity,
            and investigate security events from one dashboard.
          </p>
        </section>

        <section className="stats">
          <div className="stat-card">
            <p>Total Logs</p>
            <h3>
              {analysis
                ? Number(summary.total_logs || 0).toLocaleString()
                : "—"}
            </h3>
          </div>

          <div className="stat-card">
            <p>Valid Logs</p>
            <h3>
              {analysis
                ? Number(summary.valid_logs || 0).toLocaleString()
                : "—"}
            </h3>
          </div>

          <div className="stat-card">
            <p>Anomalies</p>
            <h3>
              {analysis
                ? Number(summary.total_anomalies ?? anomalies.length).toLocaleString()
                : "—"}
            </h3>
          </div>

          <div className="stat-card">
            <p>Security Alerts</p>
            <h3>
              {analysis
                ? Number(summary.security_alerts ?? securityFindings.length).toLocaleString()
                : "—"}
            </h3>
          </div>
        </section>

        <section className="upload-card">
          <div className="section-heading">
            <div>
              <p className="eyebrow">UPLOAD & ANALYZE</p>
              <h2>Analyze a log file</h2>
              <p>Select a log file to start the analysis pipeline.</p>
            </div>
          </div>

          <input
            type="file"
            accept=".log,.txt,.csv,.json"
            onChange={handleFileChange}
          />

          {selectedFile && (
            <div className="selected-file">
              <span className="file-icon">FILE</span>
              <div>
                <strong>{selectedFile.name}</strong>
                <p>
                  {(selectedFile.size / 1024).toFixed(2)} KB
                </p>
              </div>
            </div>
          )}

          <div className="upload-actions">
            <button
              className="primary-button"
              onClick={handleUpload}
              disabled={uploading || !selectedFile}
            >
              {uploading ? "Uploading..." : "Upload Log File"}
            </button>

            <button
              className="secondary-button"
              onClick={handleAnalyze}
              disabled={analyzing || !uploadResult?.filename}
            >
              {analyzing ? "Analyzing..." : "Analyze Logs"}
            </button>
          </div>

          {uploadStatus && (
            <p
              className={`message ${
                uploadStatus.toLowerCase().includes("success")
                  ? "success"
                  : "error"
              }`}
            >
              {uploadStatus}
            </p>
          )}

          {uploadResult && (
            <div className="upload-result">
              <p>
                <strong>Uploaded:</strong> {uploadResult.filename}
              </p>
              <p>
                <strong>Size:</strong>{" "}
                {Number(uploadResult.size_bytes || 0).toLocaleString()} bytes
              </p>
            </div>
          )}

          {analysisError && (
            <p className="message error">{analysisError}</p>
          )}
        </section>

        {analysis && (
          <section className="analysis-results">
            <div className="results-heading">
              <div>
                <p className="eyebrow">ANALYSIS COMPLETE</p>
                <h2>Analysis Results</h2>
                <p>
                  File: {analysis.filename || uploadResult?.filename}
                </p>
              </div>
              <span className="result-badge">Completed</span>
            </div>

            <section className="result-section">
              <h3>Log Levels</h3>

              {Object.keys(logLevels).length > 0 ? (
                <div className="level-grid">
                  {Object.entries(logLevels).map(([level, count]) => (
                    <div className="level-card" key={level}>
                      <span className={`level-label ${getLevelClass(level)}`}>
                        {level}
                      </span>
                      <strong>
                        {Number(count).toLocaleString()}
                      </strong>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="empty-state">No log-level counts were returned.</p>
              )}
            </section>

            <section className="result-section">
              <div className="result-section-heading">
                <h3>Security Findings</h3>
                <span className="count-badge">
                  {securityFindings.length.toLocaleString()}
                </span>
              </div>

              {securityFindings.length === 0 ? (
                <p className="empty-state">
                  No security findings were returned.
                </p>
              ) : (
                <>
                  <div className="finding-list">
                    {visibleSecurityFindings.map((finding, index) => (
                      <article
                        className="finding-card security-card"
                        key={finding.finding_id || index}
                      >
                        <div className="finding-top">
                          <h4>
                            {displayValue(
                              finding.title ||
                                finding.event_type ||
                                finding.rule_name ||
                                finding.type,
                              "Security Finding"
                            )}
                          </h4>

                          <span
                            className={`severity ${getLevelClass(
                              finding.severity
                            )}`}
                          >
                            {displayValue(finding.severity, "Unknown severity")}
                          </span>
                        </div>

                        <p className="finding-message">
                          {displayValue(
                            finding.message || finding.raw,
                            "No message provided."
                          )}
                        </p>

                        {finding.reason && (
                          <p className="finding-detail">
                            <strong>Reason:</strong>{" "}
                            {displayValue(finding.reason)}
                          </p>
                        )}

                        {finding.recommendation && (
                          <p className="recommendation">
                            <strong>Recommendation:</strong>{" "}
                            {displayValue(finding.recommendation)}
                          </p>
                        )}

                        <p className="finding-location">
                          {finding.source_file || finding.source || "File"}{" "}
                          {finding.line_number
                            ? `• Line ${finding.line_number}`
                            : ""}
                        </p>
                      </article>
                    ))}
                  </div>

                  {securityFindings.length > 100 && (
                    <button
                      className="show-more-button"
                      onClick={() => setShowAllSecurity((value) => !value)}
                    >
                      {showAllSecurity
                        ? "Show fewer security findings"
                        : `Show all ${securityFindings.length.toLocaleString()} findings`}
                    </button>
                  )}
                </>
              )}
            </section>

            <section className="result-section">
              <div className="result-section-heading">
                <h3>Anomalies</h3>
                <span className="count-badge">
                  {anomalies.length.toLocaleString()}
                </span>
              </div>

              {anomalies.length === 0 ? (
                <p className="empty-state">No anomalies were returned.</p>
              ) : (
                <>
                  <div className="finding-list">
                    {visibleAnomalies.map((anomaly, index) => (
                      <article
                        className="finding-card anomaly-card"
                        key={anomaly.finding_id || index}
                      >
                        <div className="finding-top">
                          <h4>
                            {displayValue(
                              anomaly.level,
                              "Anomaly"
                            )}
                          </h4>

                          <span className="source-badge">
                            {displayValue(
                              anomaly.sources,
                              anomaly.detection_source || "Detection"
                            )}
                          </span>
                        </div>

                        <p className="finding-message">
                          {displayValue(
                            anomaly.message,
                            "No message provided."
                          )}
                        </p>

                        {anomaly.reasons && (
                          <p className="finding-detail">
                            <strong>Reason:</strong>{" "}
                            {displayValue(anomaly.reasons)}
                          </p>
                        )}

                        {anomaly.ml_score !== undefined && (
                          <p className="finding-detail">
                            <strong>ML score:</strong>{" "}
                            {displayValue(anomaly.ml_score)}
                          </p>
                        )}

                        {anomaly.recommendation && (
                          <p className="recommendation">
                            <strong>Recommendation:</strong>{" "}
                            {displayValue(anomaly.recommendation)}
                          </p>
                        )}

                        <p className="finding-location">
                          {anomaly.source_file || anomaly.source || "File"}{" "}
                          {anomaly.line_number
                            ? `• Line ${anomaly.line_number}`
                            : ""}
                        </p>
                      </article>
                    ))}
                  </div>

                  {anomalies.length > 100 && (
                    <button
                      className="show-more-button"
                      onClick={() => setShowAllAnomalies((value) => !value)}
                    >
                      {showAllAnomalies
                        ? "Show fewer anomalies"
                        : `Show all ${anomalies.length.toLocaleString()} anomalies`}
                    </button>
                  )}
                </>
              )}
            </section>

            <section className="result-section">
              <div className="result-section-heading">
                <h3>Invalid Logs</h3>
                <span className="count-badge">
                  {invalidLogs.length.toLocaleString()}
                </span>
              </div>

              {invalidLogs.length === 0 ? (
                <p className="empty-state">
                  All log lines were parsed successfully.
                </p>
              ) : (
                <>
                  <div className="finding-list">
                    {visibleInvalidLogs.map((item, index) => (
                      <article
                        className="finding-card invalid-card"
                        key={item.line_number || index}
                      >
                        <h4>
                          Line {displayValue(item.line_number, "Unknown")}
                        </h4>

                        <p className="finding-detail">
                          <strong>Reason:</strong>{" "}
                          {displayValue(item.reason)}
                        </p>

                        <p className="finding-message">
                          {displayValue(item.raw || item.message)}
                        </p>
                      </article>
                    ))}
                  </div>

                  {invalidLogs.length > 100 && (
                    <button
                      className="show-more-button"
                      onClick={() => setShowAllInvalid((value) => !value)}
                    >
                      {showAllInvalid
                        ? "Show fewer invalid logs"
                        : `Show all ${invalidLogs.length.toLocaleString()} invalid logs`}
                    </button>
                  )}
                </>
              )}
            </section>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
