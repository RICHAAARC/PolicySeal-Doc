"""Synchronization framing for render watermark payloads."""

from __future__ import annotations

import hashlib


SYNC_MARKER = b"PSWM1"
LENGTH_BYTES = 4
CHECKSUM_BYTES = 32


class WatermarkSynchronizationError(ValueError):
    """Raised when a synchronized watermark frame is missing or invalid."""


def wrap_synchronized_payload(payload: bytes) -> bytes:
    """Wrap payload bytes with a sync marker, length, and checksum."""
    length_bytes = len(payload).to_bytes(LENGTH_BYTES, "big")
    checksum = hashlib.sha256(payload).digest()
    return SYNC_MARKER + length_bytes + payload + checksum


def unwrap_synchronized_payload(frame: bytes) -> bytes:
    """Recover payload bytes from a synchronized watermark frame."""
    marker_index = frame.find(SYNC_MARKER)
    if marker_index < 0:
        raise WatermarkSynchronizationError("sync_marker_missing")
    cursor = marker_index + len(SYNC_MARKER)
    length_end = cursor + LENGTH_BYTES
    if len(frame) < length_end:
        raise WatermarkSynchronizationError("sync_length_missing")
    payload_length = int.from_bytes(frame[cursor:length_end], "big")
    payload_start = length_end
    payload_end = payload_start + payload_length
    checksum_end = payload_end + CHECKSUM_BYTES
    if payload_length <= 0 or len(frame) < checksum_end:
        raise WatermarkSynchronizationError("sync_payload_incomplete")
    payload = frame[payload_start:payload_end]
    checksum = frame[payload_end:checksum_end]
    if hashlib.sha256(payload).digest() != checksum:
        raise WatermarkSynchronizationError("sync_checksum_mismatch")
    return payload
