import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { fetchAnalysisFindings } from "../api/analyses";
import { FindingCard } from "../components/findings/FindingCard";
import { useAnalysisContext } from "../context/AnalysisContext";
import type { Finding } from "../types/finding";

export function FindingsPage() {
  const { analysisId = "" } = useParams<{ analysisId: string }>();
  const { setActiveAnalysisId } = useAnalysisContext();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setActiveAnalysisId(analysisId);
    setLoading(true);
    setError(null);
    fetchAnalysisFindings(analysisId, {
      severity: severity || undefined,
      status: statusFilter || undefined,
    })
      .then((res) => {
        if (active) setFindings(res.findings);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load findings.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [analysisId, severity, statusFilter]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Findings</h1>
          <p className="page-sub">
            Evidence-linked findings separating confirmed issues from insufficient-evidence gaps.
          </p>
        </div>
      </div>

      <div className="card" style={{ display: "flex", gap: 16, flexWrap: "wrap", alignItems: "flex-end" }}>
        <div style={{ minWidth: 180 }}>
          <label htmlFor="sev-filter" style={{ display: "block", fontSize: 12, marginBottom: 6 }}>
            Filter by Severity
          </label>
          <select
            id="sev-filter"
            className="select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>

        <div style={{ minWidth: 220 }}>
          <label htmlFor="status-filter" style={{ display: "block", fontSize: 12, marginBottom: 6 }}>
            Filter by Evidence Status
          </label>
          <select
            id="status-filter"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="confirmed">Confirmed</option>
            <option value="potential">Potential</option>
            <option value="insufficient_evidence">Insufficient Evidence</option>
          </select>
        </div>
      </div>

      {error && <div className="banner banner-error">{error}</div>}

      {loading ? (
        <p style={{ color: "var(--text-muted)" }}>Loading findings...</p>
      ) : findings.length === 0 ? (
        <div className="card">
          <p style={{ color: "var(--text-muted)", margin: 0 }}>
            No findings match the selected filters.
          </p>
        </div>
      ) : (
        findings.map((finding, idx) => (
          <FindingCard key={`${finding.finding_id}-${idx}`} finding={finding} />
        ))
      )}
    </div>
  );
}
