import type { EvidenceRef } from "./analysis";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "confirmed" | "potential" | "insufficient_evidence";
export type AssessmentStatus = "Observed" | "Inferred" | "Not Evaluated";

export interface Finding {
  finding_id: string;
  rule_id: string;
  severity: Severity;
  status: FindingStatus;
  assessment_status: AssessmentStatus;
  confidence_score: number;
  title: string;
  description: string;
  recommendation: string;
  evidence_refs: EvidenceRef[];
  rule_version: string;
}

export interface FindingsListResponse {
  analysis_id: string;
  total: number;
  findings: Finding[];
}
