export type ObservationStatus =
  | "observed"
  | "configured"
  | "inferred"
  | "unknown"
  | "not_applicable";

export type EvidenceSource =
  | "pcap"
  | "ike_parse"
  | "lab_config"
  | "rule"
  | "ml_model";

export interface EvidenceRef {
  frame_number?: number | null;
  timestamp?: string | null;
  description: string;
}

export interface ProtocolObservation {
  field: string;
  value: unknown;
  status: ObservationStatus;
  source: EvidenceSource;
  evidence: EvidenceRef[];
}

export interface ScoreBreakdownItem {
  rule_id: string;
  finding_id: string;
  severity: string;
  status: string;
  penalty_applied: number;
}

export interface SecurityScore {
  score: number;
  max_score: number;
  risk_level: "low" | "medium" | "high" | "critical";
  score_status: "complete" | "provisional";
  evidence_coverage: number;
  coverage_note: string;
  methodology_version: string;
  penalties: ScoreBreakdownItem[];
}

export interface MLResult {
  available: boolean;
  reason?: string | null;
  predicted_class?: string | null;
  confidence?: number | null;
  probabilities: Record<string, number>;
  model_name?: string | null;
  model_version?: string | null;
  supported_classes: string[];
  low_confidence_warning: boolean;
  limitations?: string | null;
}

export interface CaptureOverview {
  packet_count: number;
  total_bytes: number;
  duration_seconds: number;
  ip_versions: string[];
  source_ips: string[];
  destination_ips: string[];
  ike_packets: number;
  esp_packets: number;
  ah_packets: number;
  other_packets: number;
}

export interface SampleCapture {
  filename: string;
  title: string;
  description: string;
  file_size: number;
}

export interface SampleListResponse {
  samples: SampleCapture[];
}

export interface AnalysisMetadata {
  analysis_id: string;
  original_filename: string;
  label?: string | null;
  notes?: string | null;
  file_size: number;
  sha256: string;
  status: "queued" | "running" | "completed" | "failed";
  created_at: string;
  completed_at?: string | null;
  parser_version?: string | null;
  error_code?: string | null;
  error_message?: string | null;
  score?: number | null;
  risk_level?: string | null;
  score_status?: string | null;
  evidence_coverage?: number | null;
  report_ready: boolean;
}

export interface AnalysisListResponse {
  total: number;
  analyses: AnalysisMetadata[];
}

export interface AnalysisSummary {
  analysis_id: string;
  original_filename: string;
  label?: string | null;
  status: "queued" | "running" | "completed" | "failed";
  created_at: string;
  completed_at?: string | null;
  parser_version?: string | null;
  capture: CaptureOverview;
  security: SecurityScore;
  observations: ProtocolObservation[];
  findings_counts: Record<string, number>;
  ml: MLResult;
}

export interface HealthStatus {
  status: string;
  app_name: string;
  api_version: string;
  parser_backend: string;
  tshark_available: boolean;
  scapy_available: boolean;
  ml_model_available: boolean;
  details: {
    max_upload_size_mb?: number;
    allowed_extensions?: string[];
  };
}
