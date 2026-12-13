import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Activity, FileText, ShieldAlert } from "lucide-react";
import { fetchAnalysisSummary } from "../api/analyses";
import { ObservationStatusBadge, SeverityBadge } from "../components/common/StatusBadge";
import { useAnalysisContext } from "../context/AnalysisContext";
import type { AnalysisSummary } from "../types/analysis";
import { formatBytes, formatDateTime, formatObservationValue } from "../utils/formatters";

export function AnalysisResultsPage() {
  const { analysisId = "" } = useParams<{ analysisId: string }>();
  const { setActiveAnalysisId } = useAnalysisContext();
  const [summary, setSummary] = useState<AnalysisSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setActiveAnalysisId(analysisId);
    setLoading(true);
    setError(null);
    fetchAnalysisSummary(analysisId)
      .then((res) => {
        if (active) setSummary(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load summary.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [analysisId]);

  if (loading) return <p style={{ color: "var(--text-muted)" }}>Loading analysis results...</p>;
  if (error || !summary) return <div className="banner banner-error">{error ?? "Not found"}</div>;

  const coveragePct = Math.round(summary.security.evidence_coverage * 100);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>{summary.label || summary.original_filename}</h1>
          <p className="page-sub">
            Analysis <code>{summary.analysis_id}</code> · Parser: {summary.parser_version ?? "unknown"} · Completed{" "}
            {formatDateTime(summary.completed_at)}
          </p>
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <Link to={`/analyses/${analysisId}/findings`} className="btn">
            <ShieldAlert size={16} />
            Findings
          </Link>
          <Link to={`/analyses/${analysisId}/traffic`} className="btn">
            <Activity size={16} />
            Traffic
          </Link>
          <Link to={`/analyses/${analysisId}/report`} className="btn btn-primary">
            <FileText size={16} />
            Report
          </Link>
        </div>
      </div>

      {summary.security.score_status === "provisional" && (
        <div className="banner banner-warn">
          <strong>Provisional Score:</strong> {summary.security.coverage_note}
        </div>
      )}

      <div className="grid-4">
        <div className="kpi-card">
          <div className="kpi-label">Rule-Based Security Score</div>
          <div className="kpi-value">
            {summary.security.score} / {summary.security.max_score}
          </div>
          <div className="kpi-sub">
            Status: <strong>{summary.security.score_status.toUpperCase()}</strong>
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Risk Band</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>
            <SeverityBadge severity={summary.security.risk_level} />
          </div>
          <div className="kpi-sub">Methodology v{summary.security.methodology_version}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Evidence Coverage</div>
          <div className="kpi-value">{coveragePct}%</div>
          <div className="progress-track" style={{ marginTop: 8 }}>
            <div className="progress-fill" style={{ width: `${coveragePct}%` }} />
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Captured Packets</div>
          <div className="kpi-value">{summary.capture.packet_count}</div>
          <div className="kpi-sub">
            {formatBytes(summary.capture.total_bytes)} · IKE {summary.capture.ike_packets} · ESP{" "}
            {summary.capture.esp_packets} · AH {summary.capture.ah_packets}
          </div>
        </div>
      </div>

      <div className="card" style={{ padding: "14px 20px" }}>
        <div className="ip-chip-group" style={{ fontSize: 13, color: "var(--text-muted)" }}>
          <span>Source IPs:</span>
          {summary.capture.source_ips.length === 0
            ? "—"
            : summary.capture.source_ips.map((ip) => <code key={`s-${ip}`}>{ip}</code>)}
          <span style={{ marginLeft: 10 }}>Destination IPs:</span>
          {summary.capture.destination_ips.length === 0
            ? "—"
            : summary.capture.destination_ips.map((ip) => <code key={`d-${ip}`}>{ip}</code>)}
          <span style={{ marginLeft: 10 }}>
            IP Versions: {summary.capture.ip_versions.join(", ") || "—"}
          </span>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">Score Methodology &amp; Penalties</h2>
          <p style={{ fontSize: 13, color: "var(--text-muted)", marginTop: 0 }}>
            Starts at 100 and subtracts configured penalties for confirmed and potential findings.
            Unknown fields incur 0 penalty.
          </p>
          {summary.security.penalties.length === 0 ? (
            <p style={{ color: "var(--text-muted)", fontSize: 14 }}>No rule penalties applied.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Penalty</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.security.penalties.map((p, idx) => (
                    <tr key={`${p.finding_id}-${idx}`}>
                      <td>
                        <code>{p.finding_id}</code>
                      </td>
                      <td>
                        <SeverityBadge severity={p.severity} />
                      </td>
                      <td>{p.status}</td>
                      <td>-{p.penalty_applied}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h2 className="card-title">ML Traffic-Pattern Prediction</h2>
          {!summary.ml.available ? (
            <div style={{ fontSize: 14, color: "var(--text-muted)" }}>
              <p style={{ marginTop: 0 }}>
                <strong>ML traffic prediction:</strong> Not configured yet ({summary.ml.reason ?? "Model not configured"})
              </p>
              <p style={{ marginBottom: 0 }}>
                ESP payload is encrypted, so findings use observable packet evidence and metadata; rule-based scoring runs independently without fake ML predictions.
              </p>
            </div>
          ) : (
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
                <span style={{ fontSize: 20, fontWeight: 700 }}>{summary.ml.predicted_class}</span>
                <span className="badge badge-info">
                  Confidence: {Math.round((summary.ml.confidence ?? 0) * 100)}%
                </span>
              </div>
              {summary.ml.low_confidence_warning && (
                <div className="banner banner-warn" style={{ marginBottom: 10 }}>
                  {summary.ml.reason}
                </div>
              )}
              <div style={{ fontSize: 13, color: "var(--text-muted)", marginBottom: 10 }}>
                Model: {summary.ml.model_name} v{summary.ml.model_version}
              </div>
              {Object.keys(summary.ml.probabilities).length > 0 && (
                <div style={{ marginBottom: 10, display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {Object.entries(summary.ml.probabilities).map(([cls, prob]) => (
                    <span key={cls} className="badge badge-info">
                      {cls}: {Math.round(prob * 100)}%
                    </span>
                  ))}
                </div>
              )}
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{summary.ml.limitations}</div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">Protocol Observations &amp; Provenance</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Field</th>
                <th>Value</th>
                <th>Status</th>
                <th>Source</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {summary.observations.map((obs) => (
                <tr key={obs.field}>
                  <td>
                    <code>{obs.field}</code>
                  </td>
                  <td>{formatObservationValue(obs.value)}</td>
                  <td>
                    <ObservationStatusBadge status={obs.status} />
                  </td>
                  <td>{obs.source}</td>
                  <td style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {obs.evidence.length === 0
                      ? "—"
                      : obs.evidence
                          .slice(0, 2)
                          .map((ev) =>
                            ev.frame_number ? `Frame #${ev.frame_number}: ${ev.description}` : ev.description,
                          )
                          .join(" | ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
