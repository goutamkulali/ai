"""End-to-end integration tests for pipeline execution, caching, and isolated evaluation."""

from __future__ import annotations

import shutil
from pathlib import Path

from config.settings import AppSettings
from dataset.generate_benchmark import build_sample_dataset
from evaluation.loader import GroundTruthLoader
from evaluation.metrics import EvaluationHarness
from models.schemas import PriorityTier, SensitivityLevel
from pipeline.orchestrator import RecoveryPipeline


def test_end_to_end_pipeline_and_isolated_evaluation(tmp_path: Path) -> None:
    dd_path, gt_path = build_sample_dataset(output_dir=tmp_path)
    settings = AppSettings(base_dir=tmp_path)
    pipeline = RecoveryPipeline(settings)

    stages: list[str] = []
    result = pipeline.run(dd_path, use_cache=True, progress_cb=lambda s, _: stages.append(s))

    assert len(stages) >= 4
    assert result.total_fragments >= 5
    assert len(result.reconstructed_files) >= 5
    assert any(
        f.sensitivity.level in (SensitivityLevel.HIGH, SensitivityLevel.CRITICAL)
        for f in result.reconstructed_files
    )
    assert any(f.priority.tier == PriorityTier.P1_CRITICAL for f in result.reconstructed_files)

    # Persisted output files exist
    result_files = list(settings.results_dir.glob("*.json"))
    assert len(result_files) == 1
    for rec in result.reconstructed_files:
        assert Path(rec.output_path).exists()

    # Second run hits cache and returns identical run_id
    cached_result = pipeline.run(dd_path, use_cache=True)
    assert cached_result.run_id == result.run_id

    # Isolated evaluation against ground truth
    gt = GroundTruthLoader().load(gt_path)
    report = EvaluationHarness().evaluate(result, gt)
    assert report.evidence_sha256_matches_gt is True
    assert report.file_recall == 1.0
    assert report.byte_recovery_ratio >= 0.95
    assert report.fragmented_reassembly_rate is not None and report.fragmented_reassembly_rate >= 0.5
    assert report.pii_detection_recall is not None and report.pii_detection_recall >= 0.85

    shutil.rmtree(tmp_path, ignore_errors=True)
