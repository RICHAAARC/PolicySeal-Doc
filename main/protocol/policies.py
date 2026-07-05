"""定义字段策略绑定结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from main.core.digest import build_stable_digest


@dataclass(frozen=True)
class FieldPolicy:
    """描述字段允许的合法处理边界。"""

    policy_id: str
    field_type: str
    allowed_transforms: tuple[str, ...]
    allowed_editors: tuple[str, ...]
    canonicalization_rule: str
    sensitivity_level: str
    version_rule: str

    def to_dict(self) -> dict:
        return asdict(self)

    def policy_hash(self) -> str:
        """生成策略摘要, 用于防止允许编辑边界被替换。"""
        return build_stable_digest(self.to_dict())
