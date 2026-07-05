"""提供最小 Merkle root 构造能力。"""

from __future__ import annotations

import hashlib


def _hash_pair(left_digest: str, right_digest: str) -> str:
    payload = f"{left_digest}:{right_digest}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_merkle_root(leaf_digests: tuple[str, ...]) -> str:
    """按给定叶子顺序构造 Merkle root。"""
    if not leaf_digests:
        raise ValueError("leaf_digests 不能为空")
    level = list(leaf_digests)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [_hash_pair(level[index], level[index + 1]) for index in range(0, len(level), 2)]
    return level[0]
