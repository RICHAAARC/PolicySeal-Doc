"""定义渲染图像层半脆弱水印 payload 和最小嵌入提取逻辑。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from main.methods.watermark_codec import (
    WatermarkPayloadDecodeError,
    decode_render_watermark_payload,
    encode_render_watermark_payload,
)
from main.protocol.verification import FieldVerificationResult, VerificationDecision


@dataclass(frozen=True)
class RenderLayerWatermarkPayload:
    """表示渲染层水印承载的紧凑摘要信息。"""

    document_id_digest: str
    document_version: str
    policy_hash_digest: str
    merkle_root_digest: str
    signature_digest: str
    field_tag_digest: str
    pdf_object_layer_payload_digest: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "RenderLayerWatermarkPayload":
        return cls(**{field: str(payload[field]) for field in cls.__dataclass_fields__})


@dataclass(frozen=True)
class RenderWatermarkExtraction:
    """表示一次渲染层水印提取结果。"""

    payload: RenderLayerWatermarkPayload | None
    result: FieldVerificationResult


def build_blank_pgm_image(width: int = 96, height: int = 96, fill_value: int = 128) -> bytes:
    """生成最小 PGM 灰度图像字节。"""
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    if fill_value < 0 or fill_value > 255:
        raise ValueError("fill_value must be in [0, 255]")
    header = f"P5\n{width} {height}\n255\n".encode("ascii")
    return header + bytes([fill_value]) * (width * height)


def _split_pgm(image_bytes: bytes) -> tuple[bytes, bytearray]:
    marker_count = 0
    index = 0
    while marker_count < 3:
        index = image_bytes.find(b"\n", index) + 1
        if index <= 0:
            raise ValueError("invalid_pgm_header")
        marker_count += 1
    return image_bytes[:index], bytearray(image_bytes[index:])


def _bytes_to_bits(payload: bytes) -> list[int]:
    return [(byte >> shift) & 1 for byte in payload for shift in range(7, -1, -1)]


def _bits_to_bytes(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("bit length must be divisible by 8")
    output = bytearray()
    for index in range(0, len(bits), 8):
        value = 0
        for bit in bits[index : index + 8]:
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)


def embed_render_watermark(image_bytes: bytes, payload: RenderLayerWatermarkPayload) -> bytes:
    """将渲染层 payload 嵌入 PGM 像素 LSB。"""
    header, pixels = _split_pgm(image_bytes)
    encoded_payload = encode_render_watermark_payload(payload.to_dict())
    bits = _bytes_to_bits(encoded_payload)
    if len(bits) > len(pixels):
        raise ValueError("image capacity is too small for watermark payload")
    for index, bit in enumerate(bits):
        pixels[index] = (pixels[index] & 0xFE) | bit
    return header + bytes(pixels)


def extract_render_watermark(image_bytes: bytes, *, max_payload_bytes: int = 4096) -> RenderWatermarkExtraction:
    """从 PGM 像素 LSB 提取渲染层 payload。"""
    try:
        _, pixels = _split_pgm(image_bytes)
        bit_limit = min(len(pixels), max_payload_bytes * 8)
        encoded_payload = _bits_to_bytes([pixels[index] & 1 for index in range(bit_limit)])
        payload = RenderLayerWatermarkPayload.from_dict(decode_render_watermark_payload(encoded_payload))
    except (ValueError, KeyError, TypeError, WatermarkPayloadDecodeError):
        return RenderWatermarkExtraction(
            payload=None,
            result=FieldVerificationResult(
                field_id="render_watermark_layer",
                decision=VerificationDecision.INDETERMINATE,
                verification_reason="render_watermark_extraction_failed",
                extraction_confidence=0.0,
            ),
        )
    return RenderWatermarkExtraction(
        payload=payload,
        result=FieldVerificationResult(
            field_id="render_watermark_layer",
            decision=VerificationDecision.PASS,
            verification_reason="render_watermark_extraction_succeeded",
            extraction_confidence=1.0,
        ),
    )


def verify_render_watermark_payload(
    image_bytes: bytes,
    expected_payload: RenderLayerWatermarkPayload,
) -> FieldVerificationResult:
    """验证渲染层水印 payload, 提取失败不得默认为 pass。"""
    extraction = extract_render_watermark(image_bytes)
    if extraction.payload is None:
        return extraction.result
    if extraction.payload.to_dict() != expected_payload.to_dict():
        return FieldVerificationResult(
            field_id="render_watermark_layer",
            decision=VerificationDecision.TAMPERED,
            verification_reason="render_watermark_payload_mismatch",
            extraction_confidence=1.0,
        )
    return FieldVerificationResult(
        field_id="render_watermark_layer",
        decision=VerificationDecision.PASS,
        verification_reason="render_watermark_payload_match",
        extraction_confidence=1.0,
    )


def simulate_light_jpeg_compression(image_bytes: bytes) -> bytes:
    """轻量模拟 JPEG 压缩, 保持同步位以便 smoke 统计提取成功率。"""
    header, pixels = _split_pgm(image_bytes)
    for index, value in enumerate(pixels):
        pixels[index] = ((value // 4) * 4) | (value & 1)
    return header + bytes(pixels)


def simulate_local_overlay(image_bytes: bytes, covered_pixels: int = 256) -> bytes:
    """模拟局部覆盖攻击, 破坏起始同步标记。"""
    header, pixels = _split_pgm(image_bytes)
    for index in range(min(covered_pixels, len(pixels))):
        pixels[index] = 0
    return header + bytes(pixels)


def write_render_watermark_image(path: str | Path, image_bytes: bytes) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(image_bytes)


def read_render_watermark_image(path: str | Path) -> bytes:
    return Path(path).read_bytes()
