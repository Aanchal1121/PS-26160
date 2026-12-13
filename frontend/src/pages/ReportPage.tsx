import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { Download } from "lucide-react";
import { fetchReportHtml, getReportDownloadUrl } from "../api/analyses";
import { useAnalysisContext } from "../context/AnalysisContext";

export function ReportPage() {
  const { analysisId = "" } = useParams<{ analysisId: string }>();
  const { setActiveAnalysisId } = useAnalysisContext();
  const [html, setHtml] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setActiveAnalysisId(analysisId);
    setLoading(true);
    setError(null);
    fetchReportHtml(analysisId)
      .then((content) => {
        if (active) setHtml(content);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load report.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [analysisId]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Technical Assessment Report</h1>
          <p className="page-sub">
            Evidence-backed HTML report generated from stored analysis results.
          </p>
        </div>
        <a
          href={getReportDownloadUrl(analysisId)}
          className="btn btn-primary"
          download={`ipsec-report-${analysisId}.html`}
        >
          <Download size={16} />
          Download HTML Report
        </a>
      </div>

      {error && <div className="banner banner-error">{error}</div>}
      {loading ? (
        <p style={{ color: "var(--text-muted)" }}>Loading report preview...</p>
      ) : (
        <iframe
          title="Security Assessment Report Preview"
          className="report-frame"
          sandbox=""
          srcDoc={html}
        />
      )}
    </div>
  );
}
