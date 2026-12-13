import type { ObservationStatus } from "../types/analysis";
import type { AssessmentStatus, FindingStatus, Severity } from "../types/finding";

export function severityLabel(sev: Severity | string): string {
  return sev.toUpperCase();
}

export function severityClass(sev: Severity | string): string {
  switch (sev.toLowerCase()) {
    case "critical":
      return "badge badge-critical";
    case "high":
      return "badge badge-high";
    case "medium":
      return "badge badge-medium";
    case "low":
      return "badge badge-low";
    default:
      return "badge badge-info";
  }
}

export function assessmentBasisClass(basis: AssessmentStatus | string): string {
  switch (basis) {
    case "Observed":
      return "badge badge-basis-observed";
    case "Inferred":
      return "badge badge-basis-inferred";
    default:
      return "badge badge-basis-not-evaluated";
  }
}

export function findingStatusLabel(status: FindingStatus | string): string {
  switch (status) {
    case "confirmed":
      return "CONFIRMED";
    case "potential":
      return "POTENTIAL";
    case "insufficient_evidence":
      return "INSUFFICIENT EVIDENCE";
    default:
      return status.toUpperCase();
  }
}

export function observationStatusLabel(status: ObservationStatus): string {
  switch (status) {
    case "observed":
      return "Observed";
    case "configured":
      return "Configured";
    case "inferred":
      return "Inferred";
    case "unknown":
      return "Unknown";
    case "not_applicable":
      return "N/A";
  }
}

export function observationStatusClass(status: ObservationStatus): string {
  return `badge badge-obs-${status}`;
}
