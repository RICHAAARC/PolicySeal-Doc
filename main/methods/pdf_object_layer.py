"""定义 PDF 对象层认证 payload 和最小读写验证逻辑。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from main.methods.pdf_payload_codec import (
    PdfPayloadDecodeError,
    decode_pdf_object_layer_payload,
    encode_pdf_object_layer_payload,
)
from main.protocol.verification import FieldVerificationResult, VerificationDecision


@dataclass(frozen=True)
class PdfObjectLayerPayload:
    """表示 PDF 对象层可保存的认证摘要信息。"""

    document_id: str
    document_version: str
    policy_hash: str
    merkle_root: str
    signature_digest: str
    field_commitment_table_digest: str
    authorized_edit_chain_digest: str
    render_layer_payload_digest: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "PdfObjectLayerPayload":
        return cls(**{field: str(payload[field]) for field in cls.__dataclass_fields__})


OBJECT_LAYER_BEGIN = b"\n%POLICYSEAL_OBJECT_LAYER_BEGIN\n"
OBJECT_LAYER_END = b"\n%POLICYSEAL_OBJECT_LAYER_END\n"


def write_pdf_object_layer_payload(source_pdf_path: str | Path, output_pdf_path: str | Path, payload: PdfObjectLayerPayload) -> None:
    """将对象层 payload 以追加对象层标记写入 PDF。"""
    source_bytes = Path(source_pdf_path).read_bytes()
    output_path = Path(output_pdf_path)
    encoded = encode_pdf_object_layer_payload(payload.to_dict())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(source_bytes + OBJECT_LAYER_BEGIN + encoded + OBJECT_LAYER_END)


def read_pdf_object_layer_payload(pdf_path: str | Path) -> PdfObjectLayerPayload | None:
    """读取最后一个对象层 payload; 缺失时返回 None。"""
    pdf_bytes = Path(pdf_path).read_bytes()
    begin_index = pdf_bytes.rfind(OBJECT_LAYER_BEGIN)
    end_index = pdf_bytes.rfind(OBJECT_LAYER_END)
    if begin_index < 0 or end_index < 0 or end_index <= begin_index:
        return None
    payload_start = begin_index + len(OBJECT_LAYER_BEGIN)
    encoded = pdf_bytes[payload_start:end_index]
    return PdfObjectLayerPayload.from_dict(decode_pdf_object_layer_payload(encoded))


def verify_pdf_object_layer_payload(
    pdf_path: str | Path,
    expected_payload: PdfObjectLayerPayload,
) -> FieldVerificationResult:
    """验证 PDF 对象层 payload, 缺失不能判为 pass。"""
    try:
        actual_payload = read_pdf_object_layer_payload(pdf_path)
    except (OSError, PdfPayloadDecodeError, KeyError, TypeError, ValueError):
        return FieldVerificationResult(
            field_id="pdf_object_layer",
            decision=VerificationDecision.INDETERMINATE,
            verification_reason="pdf_object_layer_unreadable",
            extraction_confidence=0.0,
        )
    if actual_payload is None:
        return FieldVerificationResult(
            field_id="pdf_object_layer",
            decision=VerificationDecision.INDETERMINATE,
            verification_reason="pdf_object_layer_missing",
            extraction_confidence=0.0,
        )
    if actual_payload.to_dict() != expected_payload.to_dict():
        return FieldVerificationResult(
            field_id="pdf_object_layer",
            decision=VerificationDecision.TAMPERED,
            verification_reason="pdf_object_layer_payload_mismatch",
            extraction_confidence=1.0,
        )
    return FieldVerificationResult(
        field_id="pdf_object_layer",
        decision=VerificationDecision.PASS,
        verification_reason="pdf_object_layer_payload_match",
        extraction_confidence=1.0,
    )
