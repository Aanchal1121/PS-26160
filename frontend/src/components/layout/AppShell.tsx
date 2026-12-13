import type { ReactNode } from "react";
import { NavLink, useParams } from "react-router-dom";
import {
  Activity,
  FileText,
  LayoutDashboard,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useAnalysisContext } from "../../context/AnalysisContext";

interface AppShellProps {
  children: ReactNode;
}

export function AppShell({ children }: AppShellProps) {
  const { analysisId: routeAnalysisId } = useParams<{ analysisId?: string }>();
  const { activeAnalysisId, apiOnline, health } = useAnalysisContext();

  const currentAnalysisId = routeAnalysisId || activeAnalysisId;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={26} color="#22d3ee" />
          <div>
            <div className="brand-title">IPsec VPN Analyzer</div>
            <div className="brand-sub">SIH 26160 Assessment</div>
          </div>
        </div>

        <div>
          <div className="nav-section-title">Workspace</div>
          <nav className="nav-list">
            <NavLink
              to="/"
              end
              className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
            >
              <LayoutDashboard size={17} />
              Overview
            </NavLink>
            <NavLink
              to="/analyses/new"
              className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
            >
              <Upload size={17} />
              New Analysis
            </NavLink>
          </nav>
        </div>

        <div>
          <div className="nav-section-title">Inspection Views</div>
          {currentAnalysisId ? (
            <nav className="nav-list">
              <NavLink
                to={`/analyses/${currentAnalysisId}`}
                end
                className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
              >
                <ShieldCheck size={17} />
                Results &amp; Score
              </NavLink>
              <NavLink
                to={`/analyses/${currentAnalysisId}/findings`}
                className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
              >
                <ShieldAlert size={17} />
                Findings
              </NavLink>
              <NavLink
                to={`/analyses/${currentAnalysisId}/traffic`}
                className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
              >
                <Activity size={17} />
                Traffic Analysis
              </NavLink>
              <NavLink
                to={`/analyses/${currentAnalysisId}/report`}
                className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
              >
                <FileText size={17} />
                Report
              </NavLink>
            </nav>
          ) : (
            <div style={{ fontSize: 12, color: "var(--text-muted)", padding: "4px 10px" }}>
              Upload a capture or run a demo to unlock Findings, Traffic, and Report links.
            </div>
          )}
        </div>

        <div className="sidebar-footer">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
            <span
              className={`status-dot ${apiOnline ? "status-dot-online" : "status-dot-offline"}`}
            />
            <strong style={{ color: apiOnline ? "#bbf7d0" : "#fecaca" }}>
              API {apiOnline ? "ONLINE" : "OFFLINE"}
            </strong>
          </div>
          <div style={{ color: "var(--text-muted)" }}>
            Parser: {health?.parser_backend ?? "unavailable"}
          </div>
          <div style={{ color: "var(--text-muted)" }}>
            ML: {health?.ml_model_available ? "Ready" : "Not configured"}
          </div>
        </div>
      </aside>

      <main className="main-content">{children}</main>
    </div>
  );
}
