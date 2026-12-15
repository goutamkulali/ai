"""Unit tests for PII detection, Verhoeff check, 4-signal scoring, priority, and narratives."""

from __future__ import annotations

from ai.narrative import NarrativeGenerator
from intelligence.pii_detector import PIIDetector, verhoeff_check, verhoeff_generate_digit
from intelligence.priority import PriorityAssessor
from intelligence.scoring import FourSignalScorer
from intelligence.sensitivity import SensitivityAssessor
from models.schemas import (
    FileSignatureType,
    FragmentCluster,
    PIIType,
    PriorityTier,
    ReconstructedFile,
    SensitivityLevel,
)
from recovery.reconstructor import ValidationResult


def test_verhoeff_aadhaar_validation_and_masking() -> None:
    prefix = "45123456789"
    valid_aadhaar = prefix + verhoeff_generate_digit(prefix)
    invalid_aadhaar = prefix + str((int(valid_aadhaar[-1]) + 1) % 10)
    assert verhoeff_check(valid_aadhaar) is True
    assert verhoeff_check(invalid_aadhaar) is False

    text = f"KYC record: Aadhaar {valid_aadhaar}, PAN ABCDE1234F, email user@corp.in".encode("utf-8")
    detector = PIIDetector()
    findings, _ = detector.scan(text, FileSignatureType.TEXT)

    aadhaar_hits = [f for f in findings if f.pii_type == PIIType.AADHAAR]
    pan_hits = [f for f in findings if f.pii_type == PIIType.PAN]
    assert len(aadhaar_hits) == 1
    assert aadhaar_hits[0].checksum_verified is True
    assert valid_aadhaar not in aadhaar_hits[0].masked_value
    assert valid_aadhaar not in aadhaar_hits[0].context_snippet
    assert len(pan_hits) == 1
    assert "ABCDE1234F" not in pan_hits[0].masked_value

    sensitivity = SensitivityAssessor().assess(findings, [])
    assert sensitivity.level == SensitivityLevel.CRITICAL


def test_four_signals_remain_isolated_and_priority_assigned() -> None:
    cluster = FragmentCluster(
        cluster_id="clus_0001",
        dominant_type=FileSignatureType.TEXT,
        fragment_ids=["frag_0001", "frag_0002"],
        ordered_offsets=[[0, 100], [512, 620]],
        centroid_similarity=0.84,
        relationship_method="semantic_embedding+byte_profile",
        rationale="Matched continuation.",
    )
    validation = ValidationResult(
        refined_type=FileSignatureType.TEXT,
        structural_validity=0.91,
        completeness=0.88,
        corruption_estimate=0.05,
        is_complete_structure=True,
        notes=["Valid UTF-8 text."],
    )
    scores = FourSignalScorer().score(cluster, validation)
    assert scores.relationship_confidence == 0.84
    assert scores.completeness == 0.88
    assert scores.structural_validity == 0.91
    assert scores.corruption_estimate == 0.05
    assert set(scores.signal_explanations.keys()) == {
        "relationship_confidence",
        "completeness",
        "structural_validity",
        "corruption_estimate",
    }

    sens = SensitivityAssessor().assess([], [])
    prio = PriorityAssessor().assess(sens, scores)
    assert prio.tier == PriorityTier.P3_MEDIUM

    rec = ReconstructedFile(
        file_id="rec_0001",
        cluster_id="clus_0001",
        suggested_filename="rec_0001_text.txt",
        detected_type=FileSignatureType.TEXT,
        output_path="/tmp/rec_0001_text.txt",
        size_bytes=208,
        sha256="a" * 64,
        fragment_ids=["frag_0001", "frag_0002"],
        fragment_offsets=[[0, 100], [512, 620]],
        is_complete_structure=True,
        validation_notes=["Valid UTF-8 text."],
        scores=scores,
        sensitivity=sens,
        priority=prio,
    )
    narrative = NarrativeGenerator().generate_file_narrative(rec)
    lowered = narrative.lower()
    assert "100% recovery" not in lowered
    assert "courtroom" not in lowered
    assert "relationship confidence=0.84" in lowered
