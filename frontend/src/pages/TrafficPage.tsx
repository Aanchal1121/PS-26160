import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { fetchAnalysisTraffic } from "../api/analyses";
import { ProtocolBreakdownChart, TrafficTimelineChart } from "../components/charts/TrafficCharts";
import { useAnalysisContext } from "../context/AnalysisContext";
import type { TrafficSummary } from "../types/traffic";
import { formatBytes } from "../utils/formatters";

export function TrafficPage() {
  const { analysisId = "" } = useParams<{ analysisId: string }>();
  const { setActiveAnalysisId } = useAnalysisContext();
  const [traffic, setTraffic] = useState<TrafficSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setActiveAnalysisId(analysisId);
    setLoading(true);
    setError(null);
    fetchAnalysisTraffic(analysisId)
      .then((res) => {
        if (active) setTraffic(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load traffic summary.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [analysisId]);

  if (loading) return <p style={{ color: "var(--text-muted)" }}>Loading traffic analytics...</p>;
  if (error || !traffic) return <div className="banner banner-error">{error ?? "Not found"}</div>;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Traffic Analysis</h1>
          <p className="page-sub">
            Observable packet volume, protocol distribution, and endpoint flow metadata.
          </p>
        </div>
      </div>

      <div className="grid-4">
        <div className="kpi-card">
          <div className="kpi-label">Total Volume</div>
          <div className="kpi-value">{formatBytes(traffic.total_bytes)}</div>
          <div className="kpi-sub">{traffic.total_packets} packets</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Capture Duration</div>
          <div className="kpi-value">{traffic.duration_seconds.toFixed(2)}s</div>
          <div className="kpi-sub">IP versions: {traffic.ip_versions.join(", ") || "—"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Mean Packet Size</div>
          <div className="kpi-value">{traffic.packet_size_stats.mean ?? 0} B</div>
          <div className="kpi-sub">
            Min {traffic.packet_size_stats.min ?? 0} B · Max {traffic.packet_size_stats.max ?? 0} B
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Mean IAT</div>
          <div className="kpi-value">{(traffic.iat_stats.mean ?? 0).toFixed(4)}s</div>
          <div className="kpi-sub">Std dev {(traffic.iat_stats.std ?? 0).toFixed(4)}s</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">Packet Timeline by Protocol</h2>
          <TrafficTimelineChart timeline={traffic.timeline} />
        </div>
        <div className="card">
          <h2 className="card-title">Protocol Distribution</h2>
          <ProtocolBreakdownChart protocolCounts={traffic.protocol_counts} />
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">Observed Flows ({traffic.flows.length})</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Flow</th>
                <th>Protocol</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Mean Size</th>
                <th>Duration</th>
                <th>Observed SPIs</th>
              </tr>
            </thead>
            <tbody>
              {traffic.flows.map((flow) => {
                const spis = [...flow.esp_spi_values, ...flow.ah_spi_values];
                return (
                  <tr key={flow.flow_id}>
                    <td>
                      <code>
                        {flow.src_ip ?? "?"}
                        {flow.src_port ? `:${flow.src_port}` : ""} → {flow.dst_ip ?? "?"}
                        {flow.dst_port ? `:${flow.dst_port}` : ""}
                      </code>
                    </td>
                    <td>
                      <span className="badge badge-info">{flow.protocol}</span>
                    </td>
                    <td>{flow.packet_count}</td>
                    <td>{formatBytes(flow.byte_count)}</td>
                    <td>{flow.mean_packet_size} B</td>
                    <td>{flow.duration_seconds.toFixed(3)}s</td>
                    <td>{spis.length ? <code>{spis.join(", ")}</code> : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
