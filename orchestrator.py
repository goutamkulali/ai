"""End-to-end local recovery and digital evidence intelligence pipeline.

Strictly isolated from evaluation/ and ground_truth.json.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional

from ai.narrative import NarrativeGenerator
from config.settings import AppSettings, get_settings
from intelligence.pii_detector import PIIDetector
from intelligence.priority import PriorityAssessor
from intelligence.scoring import FourSignalScorer
from intelligence.sensitivity import SensitivityAssessor
from models.schemas import (
    EvidenceMetadata,
    PipelineRunResult,
    ReconstructedFile,
)
from recovery.carver import RawDiskCarver
from recovery.clusterer import FragmentClusterer
from recovery.entropy import compute_entropy_profile
from recovery.fingerprint import sha256_hex
from recovery.reconstructor import FileReconstructor
from storage.persistence import ResultStorage

ProgressCallback = Callable[[str, float], None]


class RecoveryPipeline:
    """Orchestrates raw evidence ingestion, carving, reconstruction, and intelligence."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()
        self.settings.ensure_runtime_dirs()
        self.carver = RawDiskCarver(self.settings)
        self.clusterer = FragmentClusterer(self.settings)
        self.reconstructor = FileReconstructor(self.settings)
        self.pii_detector = PIIDetector(self.settings)
        self.sensitivity_assessor = SensitivityAssessor()
        self.scorer = FourSignalScorer()
        self.priority_assessor = PriorityAssessor()
        self.narrative_generator = NarrativeGenerator(self.settings)
        self.storage = ResultStorage(self.settings)

    def run(
        self,
        image_path: Path | str,
        use_cache: Optional[bool] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> PipelineRunResult:
        """Execute the full recovery and intelligence workflow on a .dd/raw byte file."""
        t0 = time.perf_counter()
        path = Path(image_path).resolve()
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Evidence image not found: {path}")

        self._notify(progress_cb, "Ingesting raw evidence image", 0.05)
        raw_bytes = path.read_bytes()
        img_sha = sha256_hex(raw_bytes)
        config_hash = self.storage.compute_config_hash(self.settings)

        cache_enabled = self.settings.enable_cache if use_cache is None else use_cache
        if cache_enabled:
            cached = self.storage.load_cached(img_sha, config_hash)
            if cached is not None:
                self._notify(progress_cb, "Loaded cached analysis run", 1.0)
                return cached

        warnings: List[str] = []
        if len(raw_bytes) > self.settings.max_image_scan_bytes:
            warnings.append(
                f"Image size ({len(raw_bytes)} bytes) exceeds max_image_scan_bytes "
                f"({self.settings.max_image_scan_bytes} bytes); scan truncated."
            )

        run_id = self._make_run_id(path.stem)
        evidence = EvidenceMetadata(
            image_id=f"img_{img_sha[:12]}",
            filename=path.name,
            file_path=str(path),
            size_bytes=len(raw_bytes),
            sha256=img_sha,
            sector_size=self.settings.sector_size,
        )

        # 1. Entropy timeline
        self._notify(progress_cb, "Profiling sector Shannon entropy", 0.18)
        entropy_profile = compute_entropy_profile(
            raw_bytes[: self.settings.max_image_scan_bytes],
            window_size=self.settings.entropy_window_bytes,
        )

        # 2. Carving
        self._notify(progress_cb, "Carving binary and text fragments", 0.35)
        fragments = self.carver.carve(raw_bytes, image_id=evidence.image_id)
        if not fragments:
            warnings.append("No recognizable fragments exceeded minimum size threshold.")

        # 3. Clustering
        self._notify(progress_cb, "Clustering related fragments", 0.50)
        clusters, unclustered_ids = self.clusterer.cluster(fragments)

        # 4. Reconstruction & structural validation
        self._notify(progress_cb, "Reconstructing files and validating structures", 0.65)
        artifacts = self.reconstructor.reconstruct_all(
            raw_image=raw_bytes,
            fragments=fragments,
            clusters=clusters,
            run_id=run_id,
        )

        # 5. PII, Sensitivity, Four-Signal Scoring, Priority, Narratives
        self._notify(progress_cb, "Running PII detection, four-signal scoring, and narratives", 0.82)
        reconstructed_files: List[ReconstructedFile] = []
        for art in artifacts:
            findings, keywords = self.pii_detector.scan(art.payload, art.detected_type)
            sensitivity = self.sensitivity_assessor.assess(findings, keywords)
            scores = self.scorer.score(art.cluster, art.validation)
            priority = self.priority_assessor.assess(sensitivity, scores)

            rec_file = ReconstructedFile(
                file_id=art.file_id,
                cluster_id=art.cluster.cluster_id,
                suggested_filename=art.suggested_filename,
                detected_type=art.detected_type,
                output_path=str(art.output_path),
                size_bytes=len(art.payload),
                sha256=art.sha256,
                fragment_ids=[f.fragment_id for f in art.fragments],
                fragment_offsets=[[f.offset_start, f.offset_end] for f in art.fragments],
                is_complete_structure=art.validation.is_complete_structure,
                validation_notes=art.validation.notes,
                scores=scores,
                sensitivity=sensitivity,
                priority=priority,
            )
            rec_file.narrative = self.narrative_generator.generate_file_narrative(rec_file)
            reconstructed_files.append(rec_file)

        # Sort reconstructed files by triage rank ascending, then sensitivity/size
        reconstructed_files.sort(key=lambda item: (item.priority.triage_rank, -item.size_bytes))

        exec_narrative = self.narrative_generator.generate_executive_narrative(
            evidence=evidence,
            total_fragments=len(fragments),
            files=reconstructed_files,
            unclustered_ids=unclustered_ids,
            warnings=warnings,
        )

        elapsed = round(time.perf_counter() - t0, 4)
        result = PipelineRunResult(
            run_id=run_id,
            config_hash=config_hash,
            evidence=evidence,
            entropy_profile=entropy_profile,
            total_fragments=len(fragments),
            fragments=fragments,
            clusters=clusters,
            reconstructed_files=reconstructed_files,
            unclustered_fragment_ids=unclustered_ids,
            executive_narrative=exec_narrative,
            warnings=warnings,
            execution_time_sec=elapsed,
        )

        self._notify(progress_cb, "Persisting analysis results and cache", 0.95)
        self.storage.save_run(result, write_cache=cache_enabled)
        self._notify(progress_cb, "Analysis complete", 1.0)
        return result

    @staticmethod
    def _make_run_id(stem: str) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        short = uuid.uuid4().hex[:6]
        safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in stem)[:24]
        return f"{ts}_{safe_stem}_{short}"

    @staticmethod
    def _notify(cb: Optional[ProgressCallback], stage: str, progress: float) -> None:
        if cb is not None:
            cb(stage, progress)
