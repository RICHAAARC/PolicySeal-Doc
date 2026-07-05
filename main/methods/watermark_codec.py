"""Stable codec for render watermark payloads."""

from __future__ import annotations

import json
from typing import Any

from main.core.digest import stable_json_dumps
from main.methods.watermark_synchronization import (
    WatermarkSynchronizationError,
    unwrap_synchronized_payload,
    wrap_synchronized_payload,
)


REQUIRED_RENDER_WATERMARK_FIELDS = (
    "document_id_digest",
    "document_version",
    "policy_hash_digest",
    "merkle_root_digest",
    "signature_digest",
    "field_tag_digest",
    "pdf_object_layer_payload_digest",
)


class WatermarkPayloadDecodeError(ValueError):
    """Raised when a render watermark payload cannot be decoded."""


def validate_render_watermark_payload(payload: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    for field_name in REQUIRED_RENDER_WATERMARK_FIELDS:
        value = payload.get(field_name)
        if not isinstance(value, str) or not value:
            violations.append(f"{field_name} must be a non-empty string")
    return violations


def encode_render_watermark_payload(payload: dict[str, Any]) -> bytes:
    """Encode and synchronize a render watermark payload."""
    violations = validate_render_watermark_payload(payload)
    if violations:
        raise ValueError("; ".join(violations))
    stable_payload = {field: payload[field] for field in REQUIRED_RENDER_WATERMARK_FIELDS}
    return wrap_synchronized_payload(stable_json_dumps(stable_payload).encode("utf-8"))


def decode_render_watermark_payload(encoded_payload: bytes) -> dict[str, str]:
    """Decode and validate a synchronized render watermark payload."""
    try:
        payload_bytes = unwrap_synchronized_payload(encoded_payload)
        decoded = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, WatermarkSynchronizationError) as exc:
        raise WatermarkPayloadDecodeError("invalid_render_watermark_payload") from exc
    if not isinstance(decoded, dict):
        raise WatermarkPayloadDecodeError("render_watermark_payload_must_be_object")
    violations = validate_render_watermark_payload(decoded)
    if violations:
        raise WatermarkPayloadDecodeError("; ".join(violations))
    return {field: str(decoded[field]) for field in REQUIRED_RENDER_WATERMARK_FIELDS}
