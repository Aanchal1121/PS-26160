import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { UploadCloud } from "lucide-react";
import { uploadAnalysis } from "../api/analyses";
import { formatBytes } from "../utils/formatters";

export function NewAnalysisPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [file, setFile] = useState<File | null>(null);
  const [label, setLabel] = useState("");
  const [notes, setNotes] = useState("");
  const [labConfigJson, setLabConfigJson] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selectFile = (candidate: File | null) => {
    setError(null);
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
    setFile(candidate);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Please select a .pcap or .pcapng file to upload.");
      return;
    }
    if (labConfigJson.trim()) {
      try {
        const parsed = JSON.parse(labConfigJson);
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          setError("Optional lab configuration must be a valid JSON object.");
          return;
        }
      } catch {
        setError("Optional lab configuration is not valid JSON.");
        return;
      }
    }

    setSubmitting(true);
    setError(null);
    try {
      const result = await uploadAnalysis({
        file,
        label,
        notes,
        labConfigJson,
      });
      navigate(`/analyses/${result.analysis_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload and analysis failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>New Analysis</h1>
          <p className="page-sub">
            Upload an authorized `.pcap` or `.pcapng` capture for protocol inspection and security assessment.
          </p>
        </div>
      </div>

      <div className="banner banner-info">
        Analyze only traffic you are authorized to inspect. Encrypted ESP payloads are never decrypted,
        and unavailable negotiation fields remain marked as <strong>Unknown</strong>.
      </div>

      {error && <div className="banner banner-error">{error}</div>}

      <form className="card" onSubmit={(e) => void handleSubmit(e)}>
        <div className="form-group">
          <label>Capture File (.pcap or .pcapng)</label>
          <div
            className={`dropzone ${dragActive ? "active" : ""}`}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              selectFile(e.dataTransfer.files?.[0] ?? null);
            }}
          >
            <UploadCloud size={34} color="#60a5fa" style={{ marginBottom: 8 }} />
            {file ? (
              <div>
                <strong>{file.name}</strong> ({formatBytes(file.size)})
                <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                  Click or drop another file to replace
                </div>
              </div>
            ) : (
              <div>
                <strong>Click to browse</strong> or drag and drop a `.pcap` / `.pcapng` file here
              </div>
            )}
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng"
              style={{ display: "none" }}
              onChange={(e) => selectFile(e.target.files?.[0] ?? null)}
            />
          </div>
        </div>

        <div className="grid-2" style={{ marginBottom: 0 }}>
          <div className="form-group">
            <label htmlFor="label-input">Analysis Label (Optional)</label>
            <input
              id="label-input"
              className="input"
              placeholder="e.g., strongSwan Lab Tunnel Run #4"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>

          <div className="form-group">
            <label htmlFor="notes-input">Notes (Optional)</label>
            <input
              id="notes-input"
              className="input"
              placeholder="Capture vantage point or test scenario notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
        </div>

        <div className="form-group">
          <label htmlFor="lab-config-input">
            Optional Lab Configuration Evidence JSON (Advanced)
          </label>
          <textarea
            id="lab-config-input"
            className="textarea"
            rows={3}
            placeholder='{"mode": "tunnel", "pfs_enabled": true, "replay_protection": true}'
            value={labConfigJson}
            onChange={(e) => setLabConfigJson(e.target.value)}
          />
        </div>

        <button type="submit" className="btn btn-primary" disabled={submitting}>
          {submitting ? "Analyzing Capture..." : "Upload & Analyze"}
        </button>
      </form>
    </div>
  );
}
