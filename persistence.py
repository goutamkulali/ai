"""JSON persistence and SHA-256 + config-hash caching for pipeline runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import List, Optional

from config.settings import AppSettings, get_settings
from models.schemas import PipelineRunResult


class ResultStorage:
    """Handles saving/loading PipelineRunResult objects in results/ and cache/."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()
        self.settings.ensure_runtime_dirs()

    @staticmethod
    def compute_config_hash(settings: AppSettings) -> str:
        """Compute deterministic hash of carving/clustering feature settings."""
        payload = json.dumps(
            {
                "sector_size": settings.sector_size,
                "min_fragment_bytes": settings.min_fragment_bytes,
                "enable_semantic_clustering": settings.enable_semantic_clustering,
                "enable_llm_narrative": settings.enable_llm_narrative,
                "llm_provider": settings.llm_provider,
                "clustering_similarity_threshold": settings.clustering_similarity_threshold,
                "embedding_dimensions": settings.embedding_dimensions,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]

    @staticmethod
    def cache_key(image_sha256: str, config_hash: str) -> str:
        return f"{image_sha256[:24]}_{config_hash}"

    def load_cached(self, image_sha256: str, config_hash: str) -> Optional[PipelineRunResult]:
        """Return cached PipelineRunResult if present and valid."""
        path = self.settings.cache_dir / f"{self.cache_key(image_sha256, config_hash)}.json"
        if not path.exists():
            return None
        try:
            return PipelineRunResult.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def save_run(self, result: PipelineRunResult, write_cache: bool = True) -> Path:
        """Persist run output to results/<run_id>.json and optionally cache/."""
        serialized = result.model_dump_json(indent=2)
        result_path = self.settings.results_dir / f"{result.run_id}.json"
        result_path.write_text(serialized, encoding="utf-8")

        if write_cache:
            c_key = self.cache_key(result.evidence.sha256, result.config_hash)
            cache_path = self.settings.cache_dir / f"{c_key}.json"
            cache_path.write_text(serialized, encoding="utf-8")

        return result_path

    def list_runs(self) -> List[Path]:
        """Return persisted result JSON paths sorted newest first."""
        if not self.settings.results_dir.exists():
            return []
        return sorted(
            self.settings.results_dir.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

    def load_run(self, path: Path) -> PipelineRunResult:
        """Load a persisted PipelineRunResult from disk."""
        return PipelineRunResult.model_validate_json(path.read_text(encoding="utf-8"))
