"""Stable codec for PDF object layer payloads."""

from __future__ import annotations

import json
from typing import Any

from main.core.digest import stable_json_dumps


REQUIRED_PDF_OBJECT_LAYER_FIELDS = (
    "document_id",
    "document_version",
    "policy_hash",
    "merkle_root",
    "signature_digest",
    "field_commitment_table_digest",
    "authorized_edit_chain_digest",
    "render_layer_payload_digest",
)


class PdfPayloadDecodeError(ValueError):
    """Raised when a PDF object layer payload cannot be decoded."""


def validate_pdf_object_layer_payload(payload: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    for field_name in REQUIRED_PDF_OBJECT_LAYER_FIELDS:
        value = payload.get(field_name)
        if not isinstance(value, str) or not value:
            violations.append(f"{field_name} must be a non-empty string")
    return violations


def encode_pdf_object_layer_payload(payload: dict[str, Any]) -> bytes:
    """Encode a governed payload using stable JSON."""
    violations = validate_pdf_object_layer_payload(payload)
    if violations:
        raise ValueError("; ".join(violations))
    return stable_json_dumps({field: payload[field] for field in REQUIRED_PDF_OBJECT_LAYER_FIELDS}).encode("utf-8")


def decode_pdf_object_layer_payload(encoded_payload: bytes) -> dict[str, str]:
    """Decode and validate a governed PDF object layer payload."""
    try:
        decoded = json.loads(encoded_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PdfPayloadDecodeError("invalid_pdf_object_layer_payload") from exc
    if not isinstance(decoded, dict):
        raise PdfPayloadDecodeError("pdf_object_layer_payload_must_be_object")
    violations = validate_pdf_object_layer_payload(decoded)
    if violations:
        raise PdfPayloadDecodeError("; ".join(violations))
    return {field: str(decoded[field]) for field in REQUIRED_PDF_OBJECT_LAYER_FIELDS}
