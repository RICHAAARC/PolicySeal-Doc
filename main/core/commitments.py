"""提供字段承诺摘要能力。"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import hmac
from typing import Any

from main.core.digest import stable_json_dumps


def build_hmac_sha256_digest(key: bytes, payload: Mapping[str, Any]) -> str:
    """使用调用方提供的密钥对稳定 payload 生成 HMAC-SHA256 摘要。"""
    if not isinstance(key, bytes) or not key:
        raise ValueError("key 必须是非空 bytes")
    message = stable_json_dumps(dict(payload)).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def build_field_commitment_digest(
    key: bytes,
    *,
    document_id: str,
    document_version: str,
    field_id: str,
    field_type: str,
    canonical_value_digest: str,
    policy_id: str,
    policy_hash: str,
) -> str:
    """构造字段承诺摘要, 只绑定规范化值摘要而不保存原始字段值。"""
    payload = {
        "document_id": document_id,
        "document_version": document_version,
        "field_id": field_id,
        "field_type": field_type,
        "canonical_value_digest": canonical_value_digest,
        "policy_id": policy_id,
        "policy_hash": policy_hash,
    }
    return build_hmac_sha256_digest(key, payload)
