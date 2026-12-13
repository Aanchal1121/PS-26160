import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { TimelineBucket } from "../../types/traffic";

const PIE_COLORS = ["#3b82f6", "#22c55e", "#f97316", "#eab308", "#a855f7", "#94a3b8"];

const TOOLTIP_BOX_STYLE = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: 8,
  color: "#f8fafc",
};

export function TrafficTimelineChart({ timeline }: { timeline: TimelineBucket[] }) {
  if (!timeline || timeline.length === 0) {
    return (
      <div style={{ padding: "48px 16px", textAlign: "center", color: "var(--text-muted)", fontSize: 14 }}>
        No timeline buckets available for this capture.
      </div>
    );
  }

  return (
    <div style={{ width: "100%", height: 290 }}>
      <ResponsiveContainer>
        <BarChart data={timeline} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#25324b" />
          <XAxis
            dataKey="offset_seconds"
            stroke="#94a3b8"
            tickFormatter={(v) => `${Number(v).toFixed(2)}s`}
            interval="preserveStartEnd"
            fontSize={12}
          />
          <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
          <Tooltip
            contentStyle={TOOLTIP_BOX_STYLE}
            labelStyle={{ color: "#94a3b8", marginBottom: 4 }}
            itemStyle={{ color: "#f8fafc" }}
            labelFormatter={(v) => `Offset +${Number(v).toFixed(2)}s`}
          />
          <Legend />
          <Bar dataKey="ike_packets" name="IKE" stackId="a" fill="#60a5fa" />
          <Bar dataKey="esp_packets" name="ESP" stackId="a" fill="#22c55e" />
          <Bar dataKey="ah_packets" name="AH" stackId="a" fill="#f97316" />
          <Bar dataKey="other_packets" name="Other" stackId="a" fill="#64748b" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ProtocolBreakdownChart({
  protocolCounts,
}: {
  protocolCounts: Record<string, number>;
}) {
  const data = Object.entries(protocolCounts)
    .filter(([, value]) => value > 0)
    .map(([name, value]) => ({ name, value }));

  if (data.length === 0) {
    return (
      <div style={{ padding: "48px 16px", textAlign: "center", color: "var(--text-muted)", fontSize: 14 }}>
        No protocol packet counts available.
      </div>
    );
  }

  return (
    <div style={{ width: "100%", height: 290 }}>
      <ResponsiveContainer>
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            cx="50%"
            cy="48%"
            innerRadius={48}
            outerRadius={88}
            paddingAngle={2}
          >
            {data.map((entry, idx) => (
              <Cell key={entry.name} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={TOOLTIP_BOX_STYLE}
            labelStyle={{ color: "#94a3b8" }}
            itemStyle={{ color: "#f8fafc" }}
          />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
