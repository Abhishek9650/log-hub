
import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiRequest } from "../services/api";
import Navbar from "../components/Navbar";

const API_BASE_URL = "http://127.0.0.1:5000/api";

function formatDate(value) {
  if (!value) return "Date unavailable";

  return new Date(value).toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function SeverityChart({ counts = {} }) {
  const entries = Object.entries(counts);

  const total = entries.reduce(
    (sum, [, value]) => sum + Number(value || 0),
    0
  );

  if (!total) {
    return <p className="reports-muted">No severity data available.</p>;
  }

  const colors = {
    CRITICAL: "#ef4444",
    ERROR: "#f97316",
    WARNING: "#eab308",
    INFO: "#3b82f6",
    DEBUG: "#64748b",
  };

  return (
    <div className="severity-chart">
      {entries.map(([level, value]) => {
        const percentage = (Number(value) / total) * 100;

        return (
          <div className="severity-row" key={level}>
            <div className="severity-label">
              <span>{level}</span>
              <strong>{value}</strong>
            </div>

            <div className="severity-track">
              <div
                className="severity-fill"
                style={{
                  width: `${percentage}%`,
                  background: colors[level] || "#60a5fa",
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export default function Reports() {
  const navigate = useNavigate();

  const [reports, setReports] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState("");

  const fetchReports = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const data = await apiRequest("/reports");
      setReports(data.reports || []);
    } catch (err) {
      setError(err.message || "Unable to load your reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchReports();
  }, [fetchReports]);

  async function openReport(reportId) {
    setDetailsLoading(true);
    setError("");

    try {
      const data = await apiRequest(`/reports/${reportId}`);
      setSelectedReport(data.report);
    } catch (err) {
      setError(err.message || "Unable to open this report.");
    } finally {
      setDetailsLoading(false);
    }
  }

  async function downloadPDF(reportId) {
    setDownloading(reportId);
    setError("");

    try {
      const token = localStorage.getItem("loghub_token");

      if (!token) {
        navigate("/login", { replace: true });
        return;
      }

      // Flask must expose this authenticated PDF endpoint.
      const response = await fetch(
        `${API_BASE_URL}/reports/${reportId}/download/pdf`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      if (!response.ok) {
        const contentType =
          response.headers.get("content-type") || "";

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
      link.download = `LogHub_Report_${reportId}.pdf`;

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message || "Could not download PDF report.");
    } finally {
      setDownloading("");
    }
  }

  const selectedSummary = selectedReport?.summary || {};
  const selectedCriticality =
    selectedReport?.criticality_summary || {};

  return (
    <div className="reports-page">
      <Navbar />

      <main className="reports-main">

        <section className="reports-heading">
          <div>
            <span className="reports-eyebrow">
              YOUR WORKSPACE
            </span>

            <h1>Analysis Reports</h1>

            <p>
              Review, explore and download your previous log analyses.
            </p>
          </div>

          <button
            className="reports-refresh-button"
            onClick={fetchReports}
            disabled={loading}
          >
            {loading ? "Loading..." : "↻ Refresh"}
          </button>
        </section>

        {error && (
          <div className="reports-error" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <div className="reports-empty">
            <div className="reports-loader" />
            <p>Loading your reports...</p>
          </div>
        ) : reports.length === 0 ? (
          <section className="reports-empty">
            <div className="reports-empty-icon">▤</div>

            <h2>No reports yet</h2>

            <p>
              Your saved analysis reports will appear here
              after you analyse a log file.
            </p>

            <button
              className="reports-primary-button"
              onClick={() => navigate("/dashboard")}
            >
              Analyse Logs
            </button>
          </section>
        ) : (
          <>
            <section className="reports-overview">
              <div className="reports-overview-card">
                <span>TOTAL REPORTS</span>
                <strong>{reports.length}</strong>
              </div>

              <div className="reports-overview-card">
                <span>TOTAL LOGS ANALYSED</span>
                <strong>
                  {reports.reduce(
                    (sum, report) =>
                      sum + Number(
                        report.summary?.total_logs || 0
                      ),
                    0
                  )}
                </strong>
              </div>

              <div className="reports-overview-card">
                <span>TOTAL ANOMALIES</span>
                <strong>
                  {reports.reduce(
                    (sum, report) =>
                      sum + Number(
                        report.summary?.total_anomalies || 0
                      ),
                    0
                  )}
                </strong>
              </div>
            </section>

            <section className="reports-content">
              <div className="reports-section-heading">
                <div>
                  <h2>Report History</h2>
                  <p>Your previously analysed log files</p>
                </div>

                <span>{reports.length} reports</span>
              </div>

              <div className="reports-table-wrapper">
                <table className="reports-table">
                  <thead>
                    <tr>
                      <th>REPORT</th>
                      <th>DATE</th>
                      <th>LOGS</th>
                      <th>ANOMALIES</th>
                      <th>ACTIONS</th>
                    </tr>
                  </thead>

                  <tbody>
                    {reports.map((report) => (
                      <tr key={report._id}>
                        <td>
                          <div className="report-file-name">
                            <span className="report-file-icon">
                              ▤
                            </span>
                            <strong>{report.filename}</strong>
                          </div>
                        </td>

                        <td>{formatDate(report.created_at)}</td>

                        <td>
                          {report.summary?.total_logs ?? 0}
                        </td>

                        <td>
                          <span className="report-anomaly-count">
                            {report.summary?.total_anomalies ?? 0}
                          </span>
                        </td>

                        <td>
                          <div className="report-actions">
                            <button
                              className="report-view-button"
                              onClick={() => openReport(report._id)}
                              disabled={detailsLoading}
                            >
                              View
                            </button>

                            <button
                              className="report-download-button"
                              onClick={() => downloadPDF(report._id)}
                              disabled={downloading === report._id}
                            >
                              {downloading === report._id
                                ? "Generating PDF..."
                                : "PDF ↓"}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {selectedReport && (
              <section className="reports-detail">
                <div className="reports-section-heading">
                  <div>
                    <span className="reports-eyebrow">
                      REPORT DETAILS
                    </span>

                    <h2>{selectedReport.filename}</h2>

                    <p>
                      Analysed on{" "}
                      {formatDate(selectedReport.created_at)}
                    </p>
                  </div>

                  <button
                    className="reports-close-button"
                    onClick={() => setSelectedReport(null)}
                  >
                    Close ×
                  </button>
                </div>

                <div className="reports-detail-stats">
                  <div>
                    <span>Total logs</span>
                    <strong>
                      {selectedSummary.total_logs ?? 0}
                    </strong>
                  </div>

                  <div>
                    <span>Valid logs</span>
                    <strong>
                      {selectedSummary.valid_logs ?? 0}
                    </strong>
                  </div>

                  <div>
                    <span>Anomalies</span>
                    <strong>
                      {selectedSummary.total_anomalies ?? 0}
                    </strong>
                  </div>

                  <div>
                    <span>Security alerts</span>
                    <strong>
                      {selectedSummary.security_alerts ?? 0}
                    </strong>
                  </div>
                </div>

                <div className="reports-chart-panel">
                  <h3>Severity Distribution</h3>

                  <SeverityChart
                    counts={selectedCriticality.level_counts || {}}
                  />
                </div>

                <div className="reports-detail-bottom">
                  <div>
                    <h3>Detection Sources</h3>

                    {Object.entries(
                      selectedCriticality.detection_source_counts || {}
                    ).length === 0 ? (
                      <p className="reports-muted">
                        No detection source data available.
                      </p>
                    ) : (
                      Object.entries(
                        selectedCriticality.detection_source_counts || {}
                      ).map(([source, count]) => (
                        <div className="source-count" key={source}>
                          <span>{source}</span>
                          <strong>{count}</strong>
                        </div>
                      ))
                    )}
                  </div>

                  <div>
                    <h3>Report Information</h3>

                    <p className="reports-muted">
                      Invalid logs: {selectedSummary.invalid_logs ?? 0}
                    </p>

                    <p className="reports-muted">
                      ML anomalies: {selectedSummary.ml_anomalies ?? 0}
                    </p>

                    <p className="reports-muted">
                      LLM analysed: {selectedSummary.llm_analyzed ?? 0}
                    </p>
                  </div>
                </div>

                <button
                  className="reports-primary-button"
                  onClick={() => downloadPDF(selectedReport._id)}
                  disabled={downloading === selectedReport._id}
                >
                  {downloading === selectedReport._id
                    ? "Generating PDF..."
                    : "↓ Download Complete PDF Report"}
                </button>
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}
