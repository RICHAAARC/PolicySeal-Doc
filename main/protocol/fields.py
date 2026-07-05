"""定义字段级协议结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class FieldBoundingBox:
    """表示字段在页面坐标系中的矩形区域。"""

    x0: float
    y0: float
    x1: float
    y1: float

    def to_tuple(self) -> tuple[float, float, float, float]:
        return (self.x0, self.y0, self.x1, self.y1)


@dataclass(frozen=True)
class FieldDescriptor:
    """表示一个被策略和承诺绑定的文档字段。"""

    document_id: str
    document_version: str
    page_id: str
    field_id: str
    field_type: str
    field_bbox: FieldBoundingBox
    canonical_value_digest: str
    policy_id: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["field_bbox"] = self.field_bbox.to_tuple()
        return data
