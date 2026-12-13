import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { Finding } from "../../types/finding";
import { AssessmentBasisBadge, FindingStatusBadge, SeverityBadge } from "../common/StatusBadge";

export function FindingCard({ finding }: { finding: Finding }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          gap: 12,
          cursor: "pointer",
        }}
        onClick={() => setExpanded((prev) => !prev)}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", marginBottom: 6 }}>
            <SeverityBadge severity={finding.severity} />
            <AssessmentBasisBadge basis={finding.assessment_status} />
            <span className="badge badge-info">
              Confidence: {Math.round(finding.confidence_score * 100)}%
            </span>
            <FindingStatusBadge status={finding.status} />
            <code>{finding.finding_id}</code>
          </div>
          <div style={{ fontSize: 16, fontWeight: 600 }}>{finding.title}</div>
          <div style={{ fontSize: 14, color: "#cbd5e1", marginTop: 4 }}>{finding.description}</div>
        </div>
        <button
          type="button"
          className="btn"
          aria-label="Toggle finding evidence and recommendation"
          style={{ padding: "6px 8px" }}
        >
          {expanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
      </div>

      {expanded && (
        <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--border)" }}>
          <div style={{ marginBottom: 10, fontSize: 14 }}>
            <strong>Recommendation:</strong> {finding.recommendation}
          </div>
          <div style={{ fontSize: 13, color: "var(--text-muted)" }}>
            <strong>Supporting Evidence:</strong>
            {finding.evidence_refs.length === 0 ? (
              <span> None recorded (insufficient capture/config evidence).</span>
            ) : (
              <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                {finding.evidence_refs.map((ev, idx) => (
                  <li key={`${finding.finding_id}-ev-${idx}`}>
                    {ev.frame_number ? `Frame #${ev.frame_number} ` : ""}
                    {ev.timestamp ? `(${ev.timestamp}) ` : ""}
                    — {ev.description}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
