"""Security rule implementations and shared rule context."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.analyzer.parser_base import ParsedCapture
from app.schemas.finding import FindingOut
from app.schemas.protocol import EvidenceRef, ProtocolObservationOut
from app.security.policy import SecurityPolicy


@dataclass(frozen=True)
class RuleContext:
    """Shared read-only inputs passed to every security rule."""

    parsed: ParsedCapture
    observations: dict[str, ProtocolObservationOut]
    traffic_summary: dict[str, Any]
    policy: SecurityPolicy

    def obs(self, field: str) -> ProtocolObservationOut | None:
        return self.observations.get(field)

    def as_list(self, field: str) -> list[Any]:
        obs = self.obs(field)
        if not obs or obs.status in ("unknown", "not_applicable"):
            return []
        if isinstance(obs.value, list):
            return obs.value
        return [obs.value]

    def has_known(self, field: str) -> bool:
        obs = self.obs(field)
        return bool(obs and obs.status in ("observed", "configured"))

    def evidence_for(self, field: str) -> list[EvidenceRef]:
        obs = self.obs(field)
        return list(obs.evidence) if obs else []
