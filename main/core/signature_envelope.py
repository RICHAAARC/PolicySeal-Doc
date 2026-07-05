"""定义签名信封的最小可序列化结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hmac
from typing import Any

from main.core.commitments import build_hmac_sha256_digest
from main.core.digest import build_stable_digest


@dataclass(frozen=True)
class SignatureEnvelope:
    """记录签名验证所需的公开元数据, 不保存私钥。"""

    key_id: str
    algorithm: str
    signature_digest: str
    signed_payload_digest: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def build_signature_envelope(key: bytes, *, key_id: str, signed_payload: Any) -> SignatureEnvelope:
    """为稳定 payload 构造测试级签名信封, 不保存密钥材料。"""
    algorithm = "HMAC-SHA256"
    signed_payload_digest = build_stable_digest(signed_payload)
    signature_digest = build_hmac_sha256_digest(
        key,
        {
            "algorithm": algorithm,
            "key_id": key_id,
            "signed_payload_digest": signed_payload_digest,
        },
    )
    return SignatureEnvelope(
        key_id=key_id,
        algorithm=algorithm,
        signature_digest=signature_digest,
        signed_payload_digest=signed_payload_digest,
    )


def verify_signature_envelope(key: bytes, envelope: SignatureEnvelope, *, signed_payload: Any) -> bool:
    """复验签名信封是否绑定当前 payload 摘要。"""
    expected = build_signature_envelope(key, key_id=envelope.key_id, signed_payload=signed_payload)
    return (
        envelope.algorithm == expected.algorithm
        and hmac.compare_digest(envelope.signed_payload_digest, expected.signed_payload_digest)
        and hmac.compare_digest(envelope.signature_digest, expected.signature_digest)
    )
