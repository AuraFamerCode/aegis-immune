"""Top Idea #1: Micro-Tissue Histology — Block-Level Chi-Square, Entropy Variance & Magic-Header Ransomware Detector."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple


KNOWN_MAGIC_HEADERS: Dict[str, Tuple[bytes, ...]] = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".gz": (b"\x1f\x8b",),
    ".elf": (b"\x7fELF",),
    ".sqlite": (b"SQLite format 3\x00",),
}

TEXT_EXTENSIONS = {".py", ".txt", ".json", ".yaml", ".yml", ".conf", ".md", ".csv", ".html", ".xml", ".js", ".ts", ".sh"}


@dataclass
class HistologyReport:
    """Micro-level byte-distribution inspection of a modified file."""

    is_partial_encryption: bool
    global_entropy: float
    max_block_entropy: float
    encrypted_block_ratio: float
    min_block_chi2: float
    header_magic_corrupted: bool
    reason: str


def _shannon_entropy(chunk: bytes) -> float:
    if not chunk:
        return 0.0
    counts = [0] * 256
    for b in chunk:
        counts[b] += 1
    n = len(chunk)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _pearson_chi2_uniform(chunk: bytes) -> float:
    """
    Pearson chi-square statistic against a uniform 256-byte distribution.
    Truly encrypted/random blocks yield chi2 near 255 (typically 180-340),
    whereas structured text/code yields chi2 >> 2000.
    """
    n = len(chunk)
    if n < 256:
        return 9999.0
    counts = [0] * 256
    for b in chunk:
        counts[b] += 1
    expected = n / 256.0
    return sum(((c - expected) ** 2) / expected for c in counts)


def analyze_file_histology(
    path: Path,
    baseline_entropy: float,
    block_size: int = 1024,
    max_read_bytes: int = 262144,
) -> HistologyReport:
    """
    Defeats modern intermittent / striped ransomware (e.g., encrypting only 15-25%
    of a file in stripes to keep global Shannon entropy below 7.4).
    """
    try:
        data = path.read_bytes()[:max_read_bytes]
    except OSError:
        return HistologyReport(False, 0.0, 0.0, 0.0, 9999.0, False, "unreadable")

    if len(data) < block_size:
        g_ent = _shannon_entropy(data)
        return HistologyReport(False, round(g_ent, 3), round(g_ent, 3), 0.0, 9999.0, False, "file_too_small")

    global_ent = _shannon_entropy(data)
    ext = path.suffix.lower()

    # Check magic-byte header corruption for known binary formats or UTF-8 destruction on text files
    header_corrupted = False
    if ext in KNOWN_MAGIC_HEADERS:
        if not any(data.startswith(sig) for sig in KNOWN_MAGIC_HEADERS[ext]):
            header_corrupted = True
    elif ext in TEXT_EXTENSIONS:
        try:
            data[:512].decode("utf-8")
        except UnicodeDecodeError:
            header_corrupted = True

    blocks = [data[i : i + block_size] for i in range(0, len(data), block_size) if len(data[i : i + block_size]) >= 512]
    if not blocks:
        return HistologyReport(False, round(global_ent, 3), round(global_ent, 3), 0.0, 9999.0, header_corrupted, "no_full_blocks")

    block_ents = [_shannon_entropy(b) for b in blocks]
    block_chi2s = [_pearson_chi2_uniform(b) for b in blocks]

    # A block looks encrypted if entropy >= 7.25 AND chi2 is close to uniform (< 380)
    encrypted_blocks = sum(1 for e, c2 in zip(block_ents, block_chi2s) if e >= 7.25 and c2 <= 380.0)
    enc_ratio = encrypted_blocks / len(blocks)
    max_ent = max(block_ents)
    min_chi2 = min(block_chi2s)

    # Partial/striped encryption signature:
    # Baseline file was structured (entropy < 6.8), now >= 1 encrypted stripe appears
    # OR header magic is destroyed alongside high-uniformity encrypted blocks.
    is_partial = (
        (baseline_entropy < 6.8 and encrypted_blocks >= 1 and enc_ratio >= 0.08)
        or (header_corrupted and encrypted_blocks >= 1)
    )
    reason = (
        f"Intermittent/partial encryption detected ({encrypted_blocks}/{len(blocks)} encrypted blocks, "
        f"global_ent={global_ent:.2f}, max_block_ent={max_ent:.2f}, min_chi2={min_chi2:.1f}, header_corrupt={header_corrupted})"
        if is_partial
        else "clean"
    )
    return HistologyReport(
        is_partial_encryption=is_partial,
        global_entropy=round(global_ent, 3),
        max_block_entropy=round(max_ent, 3),
        encrypted_block_ratio=round(enc_ratio, 3),
        min_block_chi2=round(min_chi2, 2),
        header_magic_corrupted=header_corrupted,
        reason=reason,
    )
