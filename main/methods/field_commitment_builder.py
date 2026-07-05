"""构造字段承诺表和 Merkle root。"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from main.core.commitments import build_field_commitment_digest
from main.core.merkle import build_merkle_root
from main.protocol.fields import FieldDescriptor
from main.protocol.policies import FieldPolicy


@dataclass(frozen=True)
class FieldCommitment:
    """表示单个字段的承诺结果。"""

    field_id: str
    policy_id: str
    commitment_digest: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class CommitmentBundle:
    """表示一组字段承诺及其 Merkle root。"""

    commitments: tuple[FieldCommitment, ...]
    merkle_root: str

    def to_dict(self) -> dict:
        return {
            "commitments": [commitment.to_dict() for commitment in self.commitments],
            "merkle_root": self.merkle_root,
        }


def build_commitment_bundle(
    key: bytes,
    fields: tuple[FieldDescriptor, ...],
    policies: tuple[FieldPolicy, ...],
) -> CommitmentBundle:
    """根据字段和策略构造承诺表, 该函数不保存原始字段值。"""
    policy_by_id = {policy.policy_id: policy for policy in policies}
    commitments: list[FieldCommitment] = []
    for field in sorted(fields, key=lambda item: item.field_id):
        policy = policy_by_id[field.policy_id]
        digest = build_field_commitment_digest(
            key,
            document_id=field.document_id,
            document_version=field.document_version,
            field_id=field.field_id,
            field_type=field.field_type,
            canonical_value_digest=field.canonical_value_digest,
            policy_id=field.policy_id,
            policy_hash=policy.policy_hash(),
        )
        commitments.append(FieldCommitment(field_id=field.field_id, policy_id=field.policy_id, commitment_digest=digest))
    merkle_root = build_merkle_root(tuple(commitment.commitment_digest for commitment in commitments))
    return CommitmentBundle(commitments=tuple(commitments), merkle_root=merkle_root)
