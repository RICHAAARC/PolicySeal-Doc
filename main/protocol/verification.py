"""定义三态验证结果结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum


class VerificationDecision(str, Enum):
    """表示 PolicySeal-Doc 的三态验证结果。"""

    PASS = "pass"
    TAMPERED = "tampered"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True)
class FieldVerificationResult:
    """表示单个字段的验证结果。"""

    field_id: str
    decision: VerificationDecision
    verification_reason: str
    extraction_confidence: float

    def to_dict(self) -> dict:
        data = asdict(self)
        data["decision"] = self.decision.value
        return data
