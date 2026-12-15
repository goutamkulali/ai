"""Shannon entropy calculation and windowed disk image profiling."""

from __future__ import annotations

import math
from collections import Counter
from typing import List, Tuple

from models.schemas import EntropyWindow


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(min(8.0, max(0.0, entropy)), 4)


def byte_statistics(data: bytes) -> Tuple[float, float, float]:
    """Return (ascii_ratio, printable_ratio, null_ratio) for a byte buffer."""
    if not data:
        return 0.0, 0.0, 0.0
    length = len(data)
    ascii_count = 0
    printable_count = 0
    null_count = 0
    for b in data:
        if b == 0:
            null_count += 1
        if b < 128:
            ascii_count += 1
        if (32 <= b <= 126) or b in (9, 10, 13):
            printable_count += 1
    return (
        round(ascii_count / length, 4),
        round(printable_count / length, 4),
        round(null_count / length, 4),
    )


def classify_window(entropy: float, null_ratio: float, printable_ratio: float) -> str:
    """Classify a disk window into a coarse forensic content category."""
    if null_ratio >= 0.90:
        return "zero_filled"
    if printable_ratio >= 0.78:
        return "plaintext_or_structured_text"
    if entropy >= 7.5:
        return "compressed_encrypted_or_noise"
    if entropy >= 4.5:
        return "binary_or_mixed_payload"
    return "sparse_or_header_metadata"


def compute_entropy_profile(data: bytes, window_size: int = 512) -> List[EntropyWindow]:
    """Scan raw bytes in fixed-size windows to build an entropy timeline."""
    if not data:
        return []
    windows: List[EntropyWindow] = []
    step = max(64, window_size)
    for start in range(0, len(data), step):
        end = min(len(data), start + step)
        chunk = data[start:end]
        ent = shannon_entropy(chunk)
        _, printable_ratio, null_ratio = byte_statistics(chunk)
        windows.append(
            EntropyWindow(
                offset_start=start,
                offset_end=end,
                shannon_entropy=ent,
                null_ratio=null_ratio,
                printable_ratio=printable_ratio,
                classification=classify_window(ent, null_ratio, printable_ratio),
            )
        )
    return windows
