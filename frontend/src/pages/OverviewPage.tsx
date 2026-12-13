import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Info, Play, Plus, ShieldCheck, Trash2, UploadCloud } from "lucide-react";
import {
  deleteAnalysis,
  fetchAnalysisFindings,
  fetchAnalysisSummary,
  fetchAnalysisTraffic,
  listAnalyses,
  listDemoSamples,
  runDemoAnalysis,
  uploadAnalysis,
} from "../api/analyses";
import { ProtocolBreakdownChart, TrafficTimelineChart } from "../components/charts/TrafficCharts";
import { AssessmentBasisBadge, SeverityBadge } from "../components/common/StatusBadge";
import { useAnalysisContext } from "../context/AnalysisContext";
import type {
  AnalysisMetadata,
  AnalysisSummary,
  SampleCapture,
} from "../types/analysis";
import type { Finding } from "../types/finding";
import type { TrafficSummary } from "../types/traffic";
import { formatBytes, formatDateTime } from "../utils/formatters";

const FALLBACK_SAMPLE_DESCRIPTIONS: Record<string, { title: string; description: string }> = {
  "ikev1_weak_des_dh2.pcap": {
    title: "Weak IKEv1 Aggressive Mode + DES + DH2",
    description:
      "Weak scenario: IKEv1 Aggressive Mode with DES, MD5, DH Group 2, 48h lifetime, plus non-IPsec HTTP packets.",
  },
  "ikev2_aes_gcm_strong.pcap": {
    title: "Strong IKEv2 AES-GCM-256 + DH14",
    description:
      "Strong scenario: Modern IKEv2 IKE_SA_INIT negotiating AES-GCM-256, PRF-SHA256, and MODP-2048 with ESP traffic.",
  },
  "esp_only_capture.pcapng": {
    title: "Encrypted ESP-Only NAT-T (PCAPNG)",
    description:
      "ESP-only scenario: Encrypted UDP/4500 ESP without IKE handshake, showing Not Evaluated gaps and provisional score.",
  },
};

export function OverviewPage() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const { setActiveAnalysisId, apiOnline, health, refreshHealth } = useAnalysisContext();

  const [analyses, setAnalyses] = useState<AnalysisMetadata[]>([]);
  const [samples, setSamples] = useState<SampleCapture[]>([]);
  const [selectedSample, setSelectedSample] = useState("ikev1_weak_des_dh2.pcap");

  const [activeSummary, setActiveSummary] = useState<AnalysisSummary | null>(null);
  const [activeFindings, setActiveFindings] = useState<Finding[]>([]);
  const [activeTraffic, setActiveTraffic] = useState<TrafficSummary | null>(null);

  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [runningDemo, setRunningDemo] = useState(false);
  const [switchingId, setSwitchingId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const loadActiveAnalysis = async (analysisId: string) => {
    const [sumRes, findRes, trafRes] = await Promise.all([
      fetchAnalysisSummary(analysisId),
      fetchAnalysisFindings(analysisId),
      fetchAnalysisTraffic(analysisId),
    ]);
    setActiveSummary(sumRes);
    setActiveFindings(findRes.findings);
    setActiveTraffic(trafRes);
    setActiveAnalysisId(analysisId);
  };

  const load = async (preferId?: string) => {
    setLoading(true);
    setError(null);
    try {
      const [listRes, samplesRes] = await Promise.all([
        listAnalyses(),
        listDemoSamples(),
        refreshHealth(),
      ]);
      setAnalyses(listRes.analyses);
      setSamples(samplesRes.samples);
      if (samplesRes.samples.length > 0) {
        setSelectedSample((prev) =>
          samplesRes.samples.some((s) => s.filename === prev)
            ? prev
            : samplesRes.samples[0].filename,
        );
      }

      const target =
        listRes.analyses.find((a) => a.analysis_id === preferId && a.status === "completed") ??
        listRes.analyses.find((a) => a.status === "completed");
      if (target) {
        await loadActiveAnalysis(target.analysis_id);
      } else {
        setActiveSummary(null);
        setActiveFindings([]);
        setActiveTraffic(null);
        setActiveAnalysisId(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard overview.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const pickFile = (candidate: File | null) => {
    setError(null);
    setSuccessMessage(null);
    if (!candidate) return;
    const lower = candidate.name.toLowerCase();
    if (!lower.endsWith(".pcap") && !lower.endsWith(".pcapng")) {
      setError("Only .pcap and .pcapng capture files are accepted.");
      return;
    }
    if (candidate.size === 0) {
      setError("Selected file is empty (0 bytes).");
      return;
    }
    setUploadFile(candidate);
  };

  const handleQuickUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile) {
      setError("Please select a .pcap or .pcapng file first.");
      return;
    }
    setUploading(true);
    setError(null);
    setSuccessMessage(null);
    try {
      const created = await uploadAnalysis({ file: uploadFile });
      setUploadFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await load(created.analysis_id);
      setSuccessMessage(`Capture "${created.original_filename}" analyzed successfully.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Capture upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleRunDemo = async () => {
    setRunningDemo(true);
    setError(null);
    setSuccessMessage(null);
    try {
      const created = await runDemoAnalysis(selectedSample);
      await load(created.analysis_id);
      setSuccessMessage(`Sample capture "${created.original_filename}" analyzed.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo analysis failed.");
    } finally {
      setRunningDemo(false);
    }
  };

  const handleSelectAnalysis = async (analysisId: string) => {
    setSwitchingId(analysisId);
    setError(null);
    try {
      await loadActiveAnalysis(analysisId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load selected analysis.");
    } finally {
      setSwitchingId(null);
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    setSuccessMessage(null);
    try {
      await deleteAnalysis(id);
      const nextPreferred = activeSummary?.analysis_id === id ? undefined : activeSummary?.analysis_id;
      await load(nextPreferred);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete analysis.");
    }
  };

  const selectedSampleMeta = samples.find((s) => s.filename === selectedSample);
  const sampleFallback = FALLBACK_SAMPLE_DESCRIPTIONS[selectedSample];

  const isSampleCapture = Boolean(
    activeSummary &&
      (activeSummary.label?.startsWith("Demo:") ||
        samples.some((s) => s.filename === activeSummary.original_filename)),
  );

  const totalPackets = activeSummary?.capture.packet_count ?? 0;
  const ikePackets = activeSummary?.capture.ike_packets ?? 0;
  const espPackets = activeSummary?.capture.esp_packets ?? 0;
  const ahPackets = activeSummary?.capture.ah_packets ?? 0;
  const otherPackets =
    activeSummary?.capture.other_packets ??
    Math.max(0, totalPackets - ikePackets - espPackets - ahPackets);

  const topCriticalOrHighFindings = activeFindings.filter(
    (f) =>
      f.status !== "insufficient_evidence" &&
      (f.severity === "critical" || f.severity === "high"),
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>IPsec VPN Security Dashboard</h1>
          <p className="page-sub">
            Analyze PCAP/PCAPNG captures for IKE, ESP, and AH characteristics with evidence-backed findings.
          </p>
        </div>
        <div className="header-actions">
          <span className="badge badge-info">
            <span className={`status-dot ${apiOnline ? "status-dot-online" : "status-dot-offline"}`} />
            API {apiOnline ? "ONLINE" : "OFFLINE"}
          </span>
          {health && <span className="badge badge-cyan">{health.parser_backend}</span>}
          <Link to="/analyses/new" className="btn">
            <Plus size={15} />
            Advanced Upload
          </Link>
        </div>
      </div>

      {error && <div className="banner banner-error">{error}</div>}
      {successMessage && <div className="banner banner-success">{successMessage}</div>}

      {/* Upload & Demo Control Section */}
      <div className="grid-2">
        <form className="card" onSubmit={(e) => void handleQuickUpload(e)}>
          <h2 className="card-title">Upload Capture (.pcap / .pcapng)</h2>
          <div
            className={`dropzone ${dragActive ? "active" : ""}`}
            style={{ marginBottom: 14 }}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              pickFile(e.dataTransfer.files?.[0] ?? null);
            }}
          >
            <UploadCloud size={26} color="#22d3ee" style={{ marginBottom: 6 }} />
            <div style={{ fontSize: 13.5 }}>
              {uploadFile ? (
                <span>
                  Selected: <strong>{uploadFile.name}</strong> ({formatBytes(uploadFile.size)})
                </span>
              ) : (
                <span>Drag &amp; drop or click to select a `.pcap` or `.pcapng` file</span>
              )}
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng"
              style={{ display: "none" }}
              onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <button type="submit" className="btn btn-primary" disabled={uploading || !uploadFile}>
              {uploading ? "Analyzing Capture..." : "Upload & Analyze"}
            </button>
            {uploadFile && (
              <button
                type="button"
                className="btn"
                disabled={uploading}
                onClick={() => {
                  setUploadFile(null);
                  setError(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                }}
              >
                Clear
              </button>
            )}
          </div>
        </form>

        <div className="card">
          <h2 className="card-title">Demo / Sample Capture Analysis</h2>
          <p style={{ fontSize: 13, color: "var(--text-muted)", marginTop: 0 }}>
            Test the real parser and security rule engine without your own capture using sanitized sample scenarios:
          </p>
          <div className="form-group" style={{ marginBottom: 12 }}>
            <label htmlFor="demo-sample-select">Sample Scenario</label>
            <select
              id="demo-sample-select"
              className="select"
              value={selectedSample}
              onChange={(e) => setSelectedSample(e.target.value)}
            >
              {samples.length === 0 ? (
                Object.entries(FALLBACK_SAMPLE_DESCRIPTIONS).map(([fname, meta]) => (
                  <option key={fname} value={fname}>
                    {meta.title}
                  </option>
                ))
              ) : (
                samples.map((s) => (
                  <option key={s.filename} value={s.filename}>
                    {s.title} ({formatBytes(s.file_size)})
                  </option>
                ))
              )}
            </select>
            <div style={{ fontSize: 12.5, color: "var(--text-muted)", marginTop: 8 }}>
              {selectedSampleMeta?.description ?? sampleFallback?.description ?? ""}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={runningDemo}
            onClick={() => void handleRunDemo()}
          >
            <Play size={14} />
            {runningDemo ? "Running Demo Analysis..." : "Run Demo Analysis"}
          </button>
        </div>
      </div>

      {/* Active Analysis Section */}
      {activeSummary && activeTraffic ? (
        <>
          <div
            className="card"
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 14,
              padding: "16px 20px",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <h2 style={{ margin: 0, fontSize: 18 }}>
                  {activeSummary.label || activeSummary.original_filename}
                </h2>
                {isSampleCapture && <span className="badge badge-cyan">Sample capture</span>}
                <span className="badge badge-info">
                  Duration: {activeSummary.capture.duration_seconds.toFixed(2)}s
                </span>
              </div>
              <div className="ip-chip-group" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                <span>Source IPs:</span>
                {activeSummary.capture.source_ips.length === 0 ? (
                  <span>—</span>
                ) : (
                  activeSummary.capture.source_ips.map((ip) => <code key={`src-${ip}`}>{ip}</code>)
                )}
                <span style={{ marginLeft: 8 }}>Destination IPs:</span>
                {activeSummary.capture.destination_ips.length === 0 ? (
                  <span>—</span>
                ) : (
                  activeSummary.capture.destination_ips.map((ip) => <code key={`dst-${ip}`}>{ip}</code>)
                )}
              </div>
            </div>
            <div className="header-actions">
              <Link to={`/analyses/${activeSummary.analysis_id}`} className="btn">
                Full Summary
              </Link>
              <Link to={`/analyses/${activeSummary.analysis_id}/traffic`} className="btn">
                Traffic Flows
              </Link>
              <Link to={`/analyses/${activeSummary.analysis_id}/report`} className="btn btn-primary">
                HTML Report
              </Link>
            </div>
          </div>

          {/* Distinct Security Score Card + ML Status Panel */}
          <div className="grid-2">
            <div className="score-hero-card" style={{ marginBottom: 0 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                <div>
                  <div className="kpi-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <ShieldCheck size={14} color="#22d3ee" />
                    Security Score
                  </div>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginTop: 6 }}>
                    <span style={{ fontSize: 36, fontWeight: 800, fontVariantNumeric: "tabular-nums" }}>
                      {activeSummary.security.score}
                    </span>
                    <span style={{ fontSize: 16, color: "var(--text-muted)" }}>
                      / {activeSummary.security.max_score}
                    </span>
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <SeverityBadge severity={activeSummary.security.risk_level} />
                  <span className="badge badge-info">
                    {activeSummary.security.score_status.toUpperCase()}
                  </span>
                </div>
              </div>

              <div style={{ marginTop: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--text-muted)", marginBottom: 6 }}>
                  <span>Evidence coverage</span>
                  <span>{Math.round(activeSummary.security.evidence_coverage * 100)}%</span>
                </div>
                <div className="progress-track">
                  <div
                    className="progress-fill"
                    style={{ width: `${Math.round(activeSummary.security.evidence_coverage * 100)}%` }}
                  />
                </div>
              </div>

              <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)", fontSize: 13 }}>
                <div style={{ fontWeight: 600, marginBottom: 6, color: "var(--text)" }}>
                  Why this score
                </div>
                {activeSummary.security.penalties.length > 0 ? (
                  <ul style={{ margin: "0 0 8px 18px", padding: 0, color: "var(--text-secondary)" }}>
                    {activeSummary.security.penalties.map((p, idx) => (
                      <li key={`${p.finding_id}-${idx}`}>
                        <code>{p.finding_id}</code> ({p.severity}, {p.status}): -{p.penalty_applied} pts
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p style={{ margin: "0 0 8px 0", color: "var(--text-secondary)" }}>
                    {activeSummary.security.coverage_note}
                  </p>
                )}
                {topCriticalOrHighFindings.length > 0 && (
                  <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                    <strong>Top Critical/High Issues:</strong>{" "}
                    {topCriticalOrHighFindings
                      .slice(0, 3)
                      .map((f) => f.title)
                      .join("; ")}
                  </div>
                )}
              </div>
            </div>

            <div className="card" style={{ marginBottom: 0, display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
              <div>
                <h2 className="card-title">ML Traffic-Pattern Prediction</h2>
                {!activeSummary.ml.available ? (
                  <div className="banner banner-info" style={{ marginBottom: 12 }}>
                    <strong>ML traffic prediction: Not configured yet.</strong>
                    <div style={{ fontSize: 12.5, marginTop: 4, color: "var(--text-secondary)" }}>
                      {activeSummary.ml.reason || "No trained model artifact is loaded."} Rule-based security scoring runs independently without synthetic ML guesses.
                    </div>
                  </div>
                ) : (
                  <div style={{ marginBottom: 12 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
                      <span style={{ fontSize: 20, fontWeight: 700 }}>{activeSummary.ml.predicted_class}</span>
                      <span className="badge badge-cyan">
                        Confidence: {Math.round((activeSummary.ml.confidence ?? 0) * 100)}%
                      </span>
                    </div>
                    {activeSummary.ml.low_confidence_warning && (
                      <div className="banner banner-warn" style={{ marginBottom: 8 }}>
                        {activeSummary.ml.reason}
                      </div>
                    )}
                    <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                      Model: {activeSummary.ml.model_name} v{activeSummary.ml.model_version}
                    </div>
                  </div>
                )}
              </div>

              <div
                style={{
                  display: "flex",
                  gap: 10,
                  alignItems: "flex-start",
                  padding: "12px 14px",
                  borderRadius: 8,
                  background: "rgba(7, 13, 26, 0.55)",
                  border: "1px solid var(--border)",
                  fontSize: 12.5,
                  color: "var(--text-muted)",
                }}
              >
                <Info size={16} color="#22d3ee" style={{ flexShrink: 0, marginTop: 2 }} />
                <span>
                  ESP payload is encrypted, so findings use observable packet evidence and metadata;
                  inferred results include confidence.
                </span>
              </div>
            </div>
          </div>

          {/* Packet Accounting Cards + Equation */}
          <div className="card" style={{ padding: "16px 20px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
              <h2 className="card-title" style={{ margin: 0 }}>Packet Accounting</h2>
              <div style={{ fontSize: 13, color: "var(--text-secondary)", fontVariantNumeric: "tabular-nums" }}>
                <strong>Total ({totalPackets})</strong> = IKE ({ikePackets}) + ESP ({espPackets}) + AH ({ahPackets}) + Other/non-IPsec ({otherPackets})
              </div>
            </div>
            <div className="kpi-grid-4" style={{ marginBottom: 0 }}>
              <div className="kpi-card">
                <div className="kpi-label">IKE (UDP 500/4500)</div>
                <div className="kpi-value">{ikePackets}</div>
                <div className="kpi-sub">Key exchange packets</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">ESP (Proto 50 / NAT-T)</div>
                <div className="kpi-value">{espPackets}</div>
                <div className="kpi-sub">Encrypted payload packets</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">AH (Proto 51)</div>
                <div className="kpi-value">{ahPackets}</div>
                <div className="kpi-sub">Authentication header</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Other / non-IPsec</div>
                <div className="kpi-value">{otherPackets}</div>
                <div className="kpi-sub">{formatBytes(activeSummary.capture.total_bytes)} total capture</div>
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2 className="card-title">Protocol Distribution</h2>
              <ProtocolBreakdownChart protocolCounts={activeTraffic.protocol_counts} />
            </div>
            <div className="card">
              <h2 className="card-title">Traffic Timeline</h2>
              <TrafficTimelineChart timeline={activeTraffic.timeline} />
            </div>
          </div>

          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, gap: 12, flexWrap: "wrap" }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                Security Findings ({activeFindings.length})
              </h2>
              <Link to={`/analyses/${activeSummary.analysis_id}/findings`} className="btn">
                Filter &amp; Expand Findings
              </Link>
            </div>
            {activeFindings.length === 0 ? (
              <div className="banner banner-info" style={{ marginBottom: 0 }}>
                No security findings were emitted for this capture.
              </div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th style={{ width: 92 }}>Severity</th>
                      <th style={{ width: 122 }}>Basis</th>
                      <th style={{ width: 92 }}>Confidence</th>
                      <th>Finding &amp; Evidence</th>
                      <th style={{ width: "28%", minWidth: 200 }}>Recommended Fix</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeFindings.map((f, idx) => (
                      <tr key={`${f.finding_id}-${idx}`}>
                        <td>
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td>
                          <AssessmentBasisBadge basis={f.assessment_status} />
                        </td>
                        <td style={{ fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
                          {Math.round(f.confidence_score * 100)}%
                        </td>
                        <td>
                          <div style={{ fontWeight: 600 }}>{f.title}</div>
                          <div style={{ fontSize: 13, color: "var(--text-secondary)", marginTop: 4 }}>
                            {f.description}
                          </div>
                          {f.evidence_refs.length > 0 && (
                            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 6 }}>
                              <strong>Evidence:</strong>{" "}
                              {f.evidence_refs
                                .slice(0, 2)
                                .map((ev) =>
                                  ev.frame_number ? `Frame #${ev.frame_number}: ${ev.description}` : ev.description,
                                )
                                .join(" | ")}
                              {f.evidence_refs.length > 2 && ` (+${f.evidence_refs.length - 2} more)`}
                            </div>
                          )}
                        </td>
                        <td style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                          {f.recommendation}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : (
        !loading && (
          <div className="banner banner-info">
            No analyses stored yet. Upload a `.pcap`/`.pcapng` capture or click <strong>Run Demo Analysis</strong> above to inspect results.
          </div>
        )
      )}

      {/* Analysis History */}
      <div className="card">
        <h2 className="card-title">Recent Analyses ({analyses.length})</h2>
        {loading ? (
          <p style={{ color: "var(--text-muted)" }}>Loading analyses...</p>
        ) : analyses.length === 0 ? (
          <p style={{ color: "var(--text-muted)", margin: 0 }}>No analyses recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Capture</th>
                  <th>Size</th>
                  <th>Score</th>
                  <th>Risk</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {analyses.map((item) => {
                  const isActive = activeSummary?.analysis_id === item.analysis_id;
                  return (
                    <tr key={item.analysis_id} className={isActive ? "row-active" : undefined}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className={`btn ${isActive ? "btn-primary" : ""}`}
                            style={{ padding: "4px 10px", fontSize: 13 }}
                            disabled={switchingId === item.analysis_id}
                            onClick={() => void handleSelectAnalysis(item.analysis_id)}
                          >
                            {switchingId === item.analysis_id
                              ? "Loading..."
                              : item.label || item.original_filename}
                          </button>
                          {isActive && <span className="badge badge-cyan">Viewing</span>}
                        </div>
                      </td>
                      <td>{formatBytes(item.file_size)}</td>
                      <td style={{ fontVariantNumeric: "tabular-nums" }}>
                        {item.score !== null && item.score !== undefined
                          ? `${item.score}/100`
                          : "—"}
                      </td>
                      <td>{item.risk_level ? <SeverityBadge severity={item.risk_level} /> : "—"}</td>
                      <td style={{ fontSize: 13, color: "var(--text-muted)" }}>
                        {formatDateTime(item.created_at)}
                      </td>
                      <td>
                        <div style={{ display: "flex", gap: 8 }}>
                          <Link
                            to={`/analyses/${item.analysis_id}`}
                            className="btn"
                            style={{ padding: "5px 10px", fontSize: 12 }}
                          >
                            Details
                          </Link>
                          <button
                            type="button"
                            className="btn btn-danger"
                            style={{ padding: "5px 8px" }}
                            onClick={() => void handleDelete(item.analysis_id)}
                            title="Delete analysis and capture"
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
