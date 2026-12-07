
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import "../App.css";
import { useAuth } from "../context/AuthContext";
import Navbar from "../components/Navbar";

const API_URL = "http://127.0.0.1:5000";

const getAuthHeaders = () => {
  const token = localStorage.getItem("loghub_token");

  return token
    ? { Authorization: `Bearer ${token}` }
    : {};
};

function asArray(value) {
  if (Array.isArray(value)) return value;

  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => ({
      finding_id: key,
      ...(item && typeof item === "object"
        ? item
        : { message: String(item) }),
    }));
  }

  return [];
}

function displayValue(value, fallback = "Not available") {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (Array.isArray(value)) return value.join(", ");

  if (typeof value === "object") return JSON.stringify(value);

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

function getCriticalityScore(anomaly) {
  const value =
    anomaly.criticality_score ??
    anomaly.criticality ??
    anomaly.risk_score;

  return typeof value === "number" ? value : 0;
}

export default function Dashboard() {
  const navigate = useNavigate();
  const {logout} = useAuth();

  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploadStatus, setUploadStatus] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);

  const [analysis, setAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");

  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState("");

  useEffect(() => {
    const token = localStorage.getItem("loghub_token");

    if (!token) {
      navigate("/login", { replace: true });
      return;
    }

    fetch(`${API_URL}/api/health`)
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }

        return response.json();
      })
      .then((data) => {
        setBackendStatus(
          data.database === "connected"
            ? "Backend and database connected"
            : data.message || "Backend connected"
        );
      })
      .catch(() => {
        setBackendStatus("Backend unavailable");
      });
  }, [navigate]);

  function handleLogout() {
    logout();
    navigate("/login", { replace: true });
  }

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null;

    setSelectedFile(file);
    setUploadStatus("");
    setUploadResult(null);
    setAnalysis(null);
    setAnalysisError("");
    setDownloadError("");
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
    setDownloadError("");

    try {
      const response = await fetch(`${API_URL}/api/logs/upload`, {
        method: "POST",
        headers: getAuthHeaders(),
        body: formData,
      });

      const data = await response.json();

      if (response.status === 401) {
        handleLogout();
        throw new Error("Session expired. Please log in again.");
      }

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
    setDownloadError("");

    try {
      const response = await fetch(`${API_URL}/api/logs/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getAuthHeaders(),
        },
        body: JSON.stringify({
          filename: uploadResult.filename,
        }),
      });

      const data = await response.json();

      if (response.status === 401) {
        handleLogout();
        throw new Error("Session expired. Please log in again.");
      }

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

async function handleDownloadReport() {
  if (!analysis?.report_id) {
    setDownloadError("Report ID is not available.");
    return;
  }

  setDownloading(true);
  setDownloadError("");

  try {
    const token = localStorage.getItem("loghub_token");

    if (!token) {
      handleLogout();
      return;
    }

    const response = await fetch(
      `${API_URL}/api/reports/${analysis.report_id}/download/pdf`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    );

    if (response.status === 401) {
      handleLogout();
      throw new Error("Session expired. Please log in again.");
    }

    if (!response.ok) {
      const contentType = response.headers.get("content-type") || "";
      let message = "PDF download failed.";

      if (contentType.includes("application/json")) {
        const data = await response.json();
        message = data.message || data.error || message;
      } else {
        message = await response.text() || message;
      }

      throw new Error(message);
    }

    const blob = await response.blob();

    if (blob.type !== "application/pdf") {
      throw new Error("The server did not return a valid PDF file.");
    }

    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `LogHub_Report_${analysis.report_id}.pdf`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    window.URL.revokeObjectURL(url);

  } catch (error) {
    setDownloadError(error.message || "Could not download PDF report.");
  } finally {
    setDownloading(false);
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

  // Only explicitly critical anomalies are displayed.
  // No artificial criticality is assigned to other findings.
  const topCriticalAnomalies = useMemo(() => {
    return anomalies
      .filter((anomaly) => {
        const level = String(
          anomaly.level || anomaly.severity || ""
        ).toUpperCase();

        return level === "CRITICAL";
      })
      .sort(
        (a, b) =>
          getCriticalityScore(b) - getCriticalityScore(a)
      )
      .slice(0, 5);
  }, [anomalies]);

  const logLevels = summary.level_counts || analysis?.log_levels || {};

  return (
    <div className="app">
      <Navbar backendStatus={backendStatus} />

      <main className="dashboard">
        <section className="welcome">
          <p className="eyebrow">LOG ANALYSIS PLATFORM</p>
          <h2>Understand your logs.</h2>
          <p>
            Upload server logs, identify errors, detect unusual activity,
            and investigate security events from one dashboard.
          </p>
        </section>

        {/* Summary statistics */}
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
            <p>Total Anomalies</p>
            <h3>
              {analysis
                ? Number(
                    summary.total_anomalies ?? anomalies.length
                  ).toLocaleString()
                : "—"}
            </h3>
          </div>

          <div className="stat-card">
            <p>Security Alerts</p>
            <h3>
              {analysis
                ? Number(
                    summary.security_alerts ?? securityFindings.length
                  ).toLocaleString()
                : "—"}
            </h3>
          </div>
        </section>

        {/* Upload section */}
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
                <p>{(selectedFile.size / 1024).toFixed(2)} KB</p>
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
                <strong>Uploaded:</strong>{" "}
                {uploadResult.original_filename || uploadResult.filename}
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

        {/* Analysis results */}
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

            {/* Report download */}
            <section className="result-section report-download">
              <div>
                <h3>Analysis report saved</h3>
                <p>
                  Your analysis has been saved to your account.
                  You can download the JSON report or view your report history.
                </p>
              </div>

              <div className="upload-actions">
                <button
                  className="primary-button"
                  onClick={handleDownloadReport}
                  disabled={downloading || !analysis.report_id}
                >
                  {downloading ? "Preparing..." : "Download Report's PDF"}
                </button>

                <button
                  className="secondary-button"
                  onClick={() => navigate("/reports")}
                >
                  View Report History
                </button>
              </div>

              {downloadError && (
                <p className="message error">{downloadError}</p>
              )}
            </section>

            {/* Log levels */}
            <section className="result-section">
              <h3>Log Levels</h3>

              {Object.keys(logLevels).length > 0 ? (
                <div className="level-grid">
                  {Object.entries(logLevels).map(([level, count]) => (
                    <div className="level-card" key={level}>
                      <span className={`level-label ${getLevelClass(level)}`}>
                        {level}
                      </span>

                      <strong>{Number(count).toLocaleString()}</strong>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="empty-state">
                  No log-level counts were returned.
                </p>
              )}
            </section>

            {/* Top five critical anomalies only */}
            <section className="result-section">
              <div className="result-section-heading">
                <h3>Top Critical Anomalies</h3>
                <span className="count-badge">
                  {topCriticalAnomalies.length} / 5
                </span>
              </div>

              {topCriticalAnomalies.length === 0 ? (
                <div className="empty-state">
                  <h4>No critical anomalies detected</h4>
                  <p>
                    No findings explicitly classified as CRITICAL were
                    returned by the analysis pipeline. Your report is
                    available to download above.
                  </p>
                </div>
              ) : (
                <div className="finding-list">
                  {topCriticalAnomalies.map((anomaly, index) => (
                    <article
                      className="finding-card anomaly-card"
                      key={
                        anomaly.finding_id ||
                        `${anomaly.source_file}-${anomaly.line_number}-${index}`
                      }
                    >
                      <div className="finding-top">
                        <h4>
                          Critical Finding #{index + 1}
                        </h4>

                        <span className="severity critical">
                          CRITICAL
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

                      {anomaly.criticality_score !== undefined && (
                        <p className="finding-detail">
                          <strong>Criticality score:</strong>{" "}
                          {displayValue(anomaly.criticality_score)}
                        </p>
                      )}

                      {anomaly.recommendation && (
                        <p className="recommendation">
                          <strong>Recommendation:</strong>{" "}
                          {displayValue(anomaly.recommendation)}
                        </p>
                      )}

                      <p className="finding-location">
                        {anomaly.source_file || anomaly.source || "File"}
                        {anomaly.line_number
                          ? ` • Line ${anomaly.line_number}`
                          : ""}
                      </p>
                    </article>
                  ))}
                </div>
              )}
            </section>

            {/* Security findings summary */}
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
                <p>
                  {securityFindings.length} security finding(s) were
                  identified. Full details are available in your saved
                  JSON report.
                </p>
              )}
            </section>

            {/* Invalid log summary */}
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
                <p>
                  {invalidLogs.length} invalid log line(s) were found.
                  Their details are included in your downloadable report.
                </p>
              )}
            </section>
          </section>
        )}
      </main>
    </div>
  );
}
