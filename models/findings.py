"""Shared security finding model."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Finding:
    severity: str
    service: str
    resource: str
    issue: str
    description: str
    recommendation: str
    control_id: str = "IAM-000"
    category: str = "IAM least privilege"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.upper()
        return data
