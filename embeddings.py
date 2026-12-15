"""Local-first deterministic vector embeddings for fragment semantic similarity.

Zero cloud dependencies or external model downloads required.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import List, Sequence

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{2,}")


class LocalVectorEmbedder:
    """Deterministic hashed n-gram + token projection embedder."""

    def __init__(self, dimensions: int = 256) -> None:
        self.dimensions = max(32, dimensions)

    def embed_text(self, text: str) -> List[float]:
        """Project text into an L2-normalized dense vector."""
        vec = [0.0] * self.dimensions
        cleaned = text.lower().strip()
        if not cleaned:
            return vec

        # Word tokens (weighted higher for semantic topicality)
        tokens = _TOKEN_RE.findall(cleaned)
        for tok in tokens:
            self._accumulate(vec, f"w:{tok}", weight=2.0)

        # Character 4-grams (robust to partial words and OCR/byte corruption)
        compact = re.sub(r"\s+", " ", cleaned)[:4000]
        if len(compact) >= 4:
            for idx in range(len(compact) - 3):
                gram = compact[idx : idx + 4]
                self._accumulate(vec, f"c:{gram}", weight=0.5)

        return self._l2_normalize(vec)

    def _accumulate(self, vec: List[float], feature: str, weight: float) -> None:
        digest = hashlib.blake2b(feature.encode("utf-8", errors="ignore"), digest_size=8).digest()
        bucket = int.from_bytes(digest[:4], "little") % self.dimensions
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    @staticmethod
    def _l2_normalize(vec: List[float]) -> List[float]:
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return vec
        return [round(v / norm, 6) for v in vec]

    @staticmethod
    def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
        """Cosine similarity clamped to [0.0, 1.0] for display & clustering."""
        if not vec_a or not vec_b or len(vec_a) != len(vec_b):
            return 0.0
        dot = sum(a * b for a, b in zip(vec_a, vec_b))
        norm_a = math.sqrt(sum(a * a for a in vec_a))
        norm_b = math.sqrt(sum(b * b for b in vec_b))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        sim = dot / (norm_a * norm_b)
        return round(max(0.0, min(1.0, sim)), 4)
