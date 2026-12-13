import { API_BASE_URL, apiRequest } from "./client";
import type {
  AnalysisListResponse,
  AnalysisMetadata,
  AnalysisSummary,
  HealthStatus,
  SampleListResponse,
} from "../types/analysis";
import type { FindingsListResponse } from "../types/finding";
import type { TrafficSummary } from "../types/traffic";

export function fetchHealth(): Promise<HealthStatus> {
  return apiRequest<HealthStatus>("/health");
}

export function listDemoSamples(): Promise<SampleListResponse> {
  return apiRequest<SampleListResponse>("/analyses/samples");
}

export function runDemoAnalysis(sampleName?: string): Promise<AnalysisMetadata> {
  const qs = sampleName ? `?sample_name=${encodeURIComponent(sampleName)}` : "";
  return apiRequest<AnalysisMetadata>(`/analyses/demo${qs}`, {
    method: "POST",
  });
}

export function listAnalyses(): Promise<AnalysisListResponse> {
  return apiRequest<AnalysisListResponse>("/analyses");
}

export function uploadAnalysis(params: {
  file: File;
  label?: string;
  notes?: string;
  labConfigJson?: string;
}): Promise<AnalysisMetadata> {
  const form = new FormData();
  form.append("file", params.file);
  if (params.label?.trim()) form.append("label", params.label.trim());
  if (params.notes?.trim()) form.append("notes", params.notes.trim());
  if (params.labConfigJson?.trim()) form.append("lab_config", params.labConfigJson.trim());

  return apiRequest<AnalysisMetadata>("/analyses", {
    method: "POST",
    body: form,
  });
}

export function fetchAnalysisSummary(analysisId: string): Promise<AnalysisSummary> {
  return apiRequest<AnalysisSummary>(`/analyses/${analysisId}/summary`);
}

export function fetchAnalysisFindings(
  analysisId: string,
  filters?: { severity?: string; status?: string },
): Promise<FindingsListResponse> {
  const query = new URLSearchParams();
  if (filters?.severity) query.set("severity", filters.severity);
  if (filters?.status) query.set("status", filters.status);
  const qs = query.toString() ? `?${query.toString()}` : "";
  return apiRequest<FindingsListResponse>(`/analyses/${analysisId}/findings${qs}`);
}

export function fetchAnalysisTraffic(analysisId: string): Promise<TrafficSummary> {
  return apiRequest<TrafficSummary>(`/analyses/${analysisId}/traffic`);
}

export async function fetchReportHtml(analysisId: string): Promise<string> {
  const response = await fetch(`${API_BASE_URL}/analyses/${analysisId}/report`);
  if (!response.ok) {
    throw new Error(`Unable to load report (${response.status})`);
  }
  return response.text();
}

export function getReportDownloadUrl(analysisId: string): string {
  return `${API_BASE_URL}/analyses/${analysisId}/report?download=true`;
}

export function deleteAnalysis(analysisId: string): Promise<void> {
  return apiRequest<void>(`/analyses/${analysisId}`, { method: "DELETE" });
}
