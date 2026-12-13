import type { ObservationStatus } from "../../types/analysis";
import type { AssessmentStatus, FindingStatus, Severity } from "../../types/finding";
import {
  assessmentBasisClass,
  findingStatusLabel,
  observationStatusClass,
  observationStatusLabel,
  severityClass,
  severityLabel,
} from "../../utils/severity";

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  return <span className={severityClass(severity)}>{severityLabel(severity)}</span>;
}

export function AssessmentBasisBadge({ basis }: { basis: AssessmentStatus | string }) {
  return <span className={assessmentBasisClass(basis)}>{basis}</span>;
}

export function FindingStatusBadge({ status }: { status: FindingStatus | string }) {
  return <span className="badge badge-info">{findingStatusLabel(status)}</span>;
}

export function ObservationStatusBadge({ status }: { status: ObservationStatus }) {
  return <span className={observationStatusClass(status)}>{observationStatusLabel(status)}</span>;
}
