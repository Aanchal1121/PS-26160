export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function formatObservationValue(val: unknown): string {
  if (val === null || val === undefined) return "unknown";
  if (typeof val === "boolean") return val ? "Yes" : "No";
  if (Array.isArray(val)) return val.length ? val.join(", ") : "None";
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    if ("present" in obj && "packet_count" in obj) {
      if (!obj.present) return "None observed";
      const protos = Array.isArray(obj.protocols) ? obj.protocols.join(", ") : "";
      return `Yes (${obj.packet_count} packet${obj.packet_count === 1 ? "" : "s"}${protos ? `: ${protos}` : ""})`;
    }
    return Object.entries(obj)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join(", ");
  }
  return String(val);
}
