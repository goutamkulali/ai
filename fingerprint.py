"""Byte fingerprinting, SimHash, 16-bin histograms, and string extraction."""

from __future__ import annotations

import hashlib
import math
import re
from typing import List, Sequence

_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{4,}")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def byte_histogram_16(data: bytes) -> List[float]:
    """Compute a normalized 16-bin byte-value histogram (each bin spans 16 byte values)."""
    if not data:
        return [0.0] * 16
    bins = [0] * 16
    for b in data:
        bins[b >> 4] += 1
    total = float(len(data))
    return [round(c / total, 5) for c in bins]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute cosine similarity in [0.0, 1.0] for non-negative or general vectors."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    sim = dot / (norm_a * norm_b)
    return round(max(0.0, min(1.0, sim)), 4)


def compute_simhash(data: bytes, ngram_size: int = 3) -> str:
    """Compute a deterministic 64-bit SimHash over byte n-grams, returned as 16-char hex."""
    if not data:
        return "0" * 16
    if len(data) < ngram_size:
        digest = hashlib.blake2b(data, digest_size=8).hexdigest()
        return digest

    bit_weights = [0] * 64
    limit = min(len(data) - ngram_size + 1, 8192)
    stride = 1 if limit <= 2048 else max(1, (len(data) - ngram_size + 1) // 2048)

    for idx in range(0, len(data) - ngram_size + 1, stride):
        gram = data[idx : idx + ngram_size]
        h = int.from_bytes(hashlib.blake2b(gram, digest_size=8).digest(), "big")
        for bit in range(64):
            if (h >> bit) & 1:
                bit_weights[bit] += 1
            else:
                bit_weights[bit] -= 1

    fingerprint = 0
    for bit, weight in enumerate(bit_weights):
        if weight >= 0:
            fingerprint |= 1 << bit
    return f"{fingerprint:016x}"


def simhash_similarity(hex_a: str, hex_b: str) -> float:
    """Return normalized Hamming similarity (0.0 to 1.0) between two 64-bit hex SimHashes."""
    try:
        int_a = int(hex_a, 16)
        int_b = int(hex_b, 16)
    except ValueError:
        return 0.0
    diff_bits = (int_a ^ int_b).bit_count()
    return round(1.0 - (diff_bits / 64.0), 4)


def extract_printable_strings(data: bytes, max_chars: int = 1200) -> str:
    """Extract contiguous printable ASCII/whitespace sequences from binary or text bytes."""
    if not data:
        return ""
    matches = _PRINTABLE_RUN_RE.findall(data)
    if not matches:
        return ""
    joined = " ".join(m.decode("ascii", errors="ignore").strip() for m in matches)
    collapsed = re.sub(r"\s+", " ", joined).strip()
    return collapsed[:max_chars]
