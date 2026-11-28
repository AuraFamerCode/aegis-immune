"""Cryptographic Merkle Tree Attestation for O(1) Root Proof & Fast Subtree Diffing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Tuple


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class MerkleSnapshot:
    """Immutable Merkle commitment over a sorted map of path -> file_sha256."""

    root: str
    leaf_hashes: Dict[str, str]
    leaf_count: int


def build_merkle_snapshot(path_to_sha256: Dict[str, str]) -> MerkleSnapshot:
    """Build a deterministic binary SHA-256 Merkle tree over all protected files."""
    if not path_to_sha256:
        return MerkleSnapshot(root=_h(b"AEGIS_EMPTY_TREE"), leaf_hashes={}, leaf_count=0)

    sorted_items = sorted(path_to_sha256.items(), key=lambda kv: kv[0])
    leaf_hashes = {
        path: _h(f"LEAF|{path}|{digest}".encode("utf-8"))
        for path, digest in sorted_items
    }
    level: List[str] = [leaf_hashes[path] for path, _ in sorted_items]

    while len(level) > 1:
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_h(f"NODE|{left}|{right}".encode("utf-8")))
        level = next_level

    return MerkleSnapshot(root=level[0], leaf_hashes=leaf_hashes, leaf_count=len(sorted_items))


def diff_merkle_snapshots(
    expected: MerkleSnapshot, current: MerkleSnapshot
) -> Tuple[bool, List[str], List[str], List[str]]:
    """
    Compare two Merkle commitments.
    Returns (roots_match, modified_paths, deleted_paths, added_paths).
    If roots match, exits in O(1) with empty diff lists.
    """
    if expected.root == current.root:
        return True, [], [], []

    modified: List[str] = []
    deleted: List[str] = []
    added: List[str] = []

    for path, exp_leaf in expected.leaf_hashes.items():
        cur_leaf = current.leaf_hashes.get(path)
        if cur_leaf is None:
            deleted.append(path)
        elif cur_leaf != exp_leaf:
            modified.append(path)

    for path in current.leaf_hashes:
        if path not in expected.leaf_hashes:
            added.append(path)

    return False, sorted(modified), sorted(deleted), sorted(added)
