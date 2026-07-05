"""定义授权编辑链结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hmac

from main.core.commitments import build_hmac_sha256_digest
from main.protocol.policies import FieldPolicy


@dataclass(frozen=True)
class AuthorizedEditStep:
    """表示一次由授权 token 保护的文档编辑。"""

    authorized_edit_id: str
    authorized_editor_id: str
    old_merkle_root: str
    edit_token: str
    new_merkle_root: str
    edited_fields: tuple[str, ...]
    edit_policy_id: str
    timestamp: str
    signature_digest: str

    def to_dict(self) -> dict:
        return asdict(self)


def build_edit_token_digest(
    key: bytes,
    *,
    authorized_editor_id: str,
    old_merkle_root: str,
    new_merkle_root: str,
    edited_fields: tuple[str, ...],
    edit_policy_id: str,
    timestamp: str,
) -> str:
    """生成显式 edit token, 绑定旧 root、变更字段和新 root。"""
    return build_hmac_sha256_digest(
        key,
        {
            "authorized_editor_id": authorized_editor_id,
            "edit_policy_id": edit_policy_id,
            "edited_fields": tuple(sorted(edited_fields)),
            "new_merkle_root": new_merkle_root,
            "old_merkle_root": old_merkle_root,
            "timestamp": timestamp,
        },
    )


def build_authorized_edit_step(
    key: bytes,
    *,
    authorized_edit_id: str,
    authorized_editor_id: str,
    old_merkle_root: str,
    new_merkle_root: str,
    edited_fields: tuple[str, ...],
    edit_policy_id: str,
    timestamp: str,
) -> AuthorizedEditStep:
    """构造 `old_merkle_root -> edit_token -> new_merkle_root` 编辑链步骤。"""
    edit_token = build_edit_token_digest(
        key,
        authorized_editor_id=authorized_editor_id,
        old_merkle_root=old_merkle_root,
        new_merkle_root=new_merkle_root,
        edited_fields=edited_fields,
        edit_policy_id=edit_policy_id,
        timestamp=timestamp,
    )
    signature_digest = build_hmac_sha256_digest(
        key,
        {
            "authorized_edit_id": authorized_edit_id,
            "edit_token": edit_token,
            "new_merkle_root": new_merkle_root,
            "old_merkle_root": old_merkle_root,
        },
    )
    return AuthorizedEditStep(
        authorized_edit_id=authorized_edit_id,
        authorized_editor_id=authorized_editor_id,
        old_merkle_root=old_merkle_root,
        edit_token=edit_token,
        new_merkle_root=new_merkle_root,
        edited_fields=tuple(sorted(edited_fields)),
        edit_policy_id=edit_policy_id,
        timestamp=timestamp,
        signature_digest=signature_digest,
    )


def verify_authorized_edit_step(
    key: bytes,
    step: AuthorizedEditStep,
    policy: FieldPolicy,
    *,
    old_merkle_root: str,
    new_merkle_root: str,
    changed_fields: tuple[str, ...],
) -> bool:
    """复验授权编辑链能否解释指定字段变化。"""
    if step.old_merkle_root != old_merkle_root or step.new_merkle_root != new_merkle_root:
        return False
    if step.edit_policy_id != policy.policy_id:
        return False
    if step.authorized_editor_id not in policy.allowed_editors:
        return False
    if tuple(sorted(changed_fields)) != step.edited_fields:
        return False
    expected = build_authorized_edit_step(
        key,
        authorized_edit_id=step.authorized_edit_id,
        authorized_editor_id=step.authorized_editor_id,
        old_merkle_root=old_merkle_root,
        new_merkle_root=new_merkle_root,
        edited_fields=changed_fields,
        edit_policy_id=step.edit_policy_id,
        timestamp=step.timestamp,
    )
    return hmac.compare_digest(step.edit_token, expected.edit_token) and hmac.compare_digest(
        step.signature_digest,
        expected.signature_digest,
    )
