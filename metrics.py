"""Isolated benchmark evaluation metrics comparing pipeline runs to ground truth."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from evaluation.loader import GroundTruthDataset, GroundTruthFile
from models.schemas import PipelineRunResult, ReconstructedFile


class FileEvaluationMatch(BaseModel):
    """Comparison outcome for one ground-truth embedded file."""

    gt_id: str
    logical_filename: str
    expected_type: str
    matched_file_id: Optional[str] = None
    matched_filename: Optional[str] = None
    exact_sha256_match: bool = False
    offset_overlap_ratio: float = Field(ge=0.0, le=1.0)
    type_matched: bool = False
    fragmented_reassembled: Optional[bool] = None
    expected_pii: List[str] = Field(default_factory=list)
    detected_pii: List[str] = Field(default_factory=list)
    notes: str = ""


class EvaluationReport(BaseModel):
    """Honest, isolated evaluation report against ground_truth.json."""

    dataset_name: str
    run_id: str
    evidence_sha256_matches_gt: bool
    total_gt_files: int
    total_reconstructed_files: int
    matched_gt_files: int
    exact_sha256_matches: int
    file_recall: float = Field(ge=0.0, le=1.0)
    file_precision: float = Field(ge=0.0, le=1.0)
    byte_recovery_ratio: float = Field(ge=0.0, le=1.0)
    fragmented_reassembly_rate: Optional[float] = None
    pii_detection_recall: Optional[float] = None
    per_file_matches: List[FileEvaluationMatch] = Field(default_factory=list)
    caveats: List[str] = Field(default_factory=list)


def _interval_overlap(a: Tuple[int, int], b: Tuple[int, int]) -> int:
    start = max(a[0], b[0])
    end = min(a[1], b[1])
    return max(0, end - start)


def _offset_overlap_ratio(gt_offsets: List[List[int]], rec_offsets: List[List[int]]) -> float:
    gt_total = sum(max(0, e - s) for s, e in gt_offsets)
    if gt_total == 0 or not rec_offsets:
        return 0.0
    overlap = 0
    for gs, ge in gt_offsets:
        for rs, re_ in rec_offsets:
            overlap += _interval_overlap((gs, ge), (rs, re_))
    return round(min(1.0, overlap / gt_total), 4)


class EvaluationHarness:
    """Computes isolated benchmark evaluation metrics."""

    def evaluate(
        self,
        result: PipelineRunResult,
        ground_truth: GroundTruthDataset,
    ) -> EvaluationReport:
        sha_match_img = result.evidence.sha256 == ground_truth.image_sha256
        caveats: List[str] = []
        if not sha_match_img:
            caveats.append(
                "Analyzed evidence SHA-256 does not match ground_truth.json image_sha256; "
                "metrics may be invalid for this image."
            )

        rec_files = list(result.reconstructed_files)
        matched_rec_ids: set[str] = set()
        per_file: List[FileEvaluationMatch] = []

        total_gt_bytes = 0
        recovered_gt_bytes = 0
        frag_gt_total = 0
        frag_gt_reassembled = 0
        pii_expected_total = 0
        pii_detected_total = 0

        for gt in ground_truth.files:
            total_gt_bytes += gt.byte_size
            best_rec: Optional[ReconstructedFile] = None
            best_overlap = 0.0

            for rec in rec_files:
                if rec.sha256 == gt.sha256:
                    best_rec = rec
                    best_overlap = 1.0
                    break
                ov = _offset_overlap_ratio(gt.fragment_offsets, rec.fragment_offsets)
                if ov > best_overlap:
                    best_overlap = ov
                    best_rec = rec

            is_matched = best_rec is not None and (best_overlap >= 0.35 or best_rec.sha256 == gt.sha256)
            if is_matched and best_rec is not None:
                matched_rec_ids.add(best_rec.file_id)
                exact_sha = best_rec.sha256 == gt.sha256
                recovered_gt_bytes += gt.byte_size if exact_sha else int(gt.byte_size * best_overlap)
                type_matched = best_rec.detected_type.value == gt.file_type

                frag_reassembled: Optional[bool] = None
                if gt.is_fragmented:
                    frag_gt_total += 1
                    frag_reassembled = best_overlap >= 0.85 and len(best_rec.fragment_ids) >= len(gt.fragment_offsets)
                    if frag_reassembled:
                        frag_gt_reassembled += 1

                det_pii = [k for k, v in best_rec.sensitivity.pii_counts.items() if v > 0]
                if gt.expected_pii_types:
                    pii_expected_total += len(gt.expected_pii_types)
                    pii_detected_total += sum(1 for p in gt.expected_pii_types if p in det_pii)

                per_file.append(
                    FileEvaluationMatch(
                        gt_id=gt.gt_id,
                        logical_filename=gt.logical_filename,
                        expected_type=gt.file_type,
                        matched_file_id=best_rec.file_id,
                        matched_filename=best_rec.suggested_filename,
                        exact_sha256_match=exact_sha,
                        offset_overlap_ratio=best_overlap,
                        type_matched=type_matched,
                        fragmented_reassembled=frag_reassembled,
                        expected_pii=gt.expected_pii_types,
                        detected_pii=det_pii,
                        notes=(
                            "Exact SHA-256 reconstruction."
                            if exact_sha
                            else f"Partial/offset match ({best_overlap:.0%} byte overlap)."
                        ),
                    )
                )
            else:
                if gt.is_fragmented:
                    frag_gt_total += 1
                if gt.expected_pii_types:
                    pii_expected_total += len(gt.expected_pii_types)
                per_file.append(
                    FileEvaluationMatch(
                        gt_id=gt.gt_id,
                        logical_filename=gt.logical_filename,
                        expected_type=gt.file_type,
                        exact_sha256_match=False,
                        offset_overlap_ratio=best_overlap,
                        type_matched=False,
                        fragmented_reassembled=False if gt.is_fragmented else None,
                        expected_pii=gt.expected_pii_types,
                        detected_pii=[],
                        notes="Ground truth file was not recovered above overlap threshold.",
                    )
                )

        matched_gt_count = sum(1 for m in per_file if m.matched_file_id is not None)
        exact_count = sum(1 for m in per_file if m.exact_sha256_match)
        gt_count = len(ground_truth.files)
        rec_count = len(rec_files)

        recall = round(matched_gt_count / gt_count, 4) if gt_count else 0.0
        precision = round(len(matched_rec_ids) / rec_count, 4) if rec_count else 0.0
        byte_ratio = round(min(1.0, recovered_gt_bytes / max(1, total_gt_bytes)), 4)
        frag_rate = round(frag_gt_reassembled / frag_gt_total, 4) if frag_gt_total else None
        pii_recall = round(pii_detected_total / pii_expected_total, 4) if pii_expected_total else None

        unmatched_recs = rec_count - len(matched_rec_ids)
        if unmatched_recs > 0:
            caveats.append(
                f"{unmatched_recs} reconstructed candidate(s) did not match a ground-truth file "
                "(e.g., partial/orphan chunks or false-positive carved regions)."
            )
        caveats.append(
            "Evaluation metrics apply strictly to the synthetic benchmark dataset and must not "
            "be extrapolated to arbitrary real-world media."
        )

        return EvaluationReport(
            dataset_name=ground_truth.dataset_name,
            run_id=result.run_id,
            evidence_sha256_matches_gt=sha_match_img,
            total_gt_files=gt_count,
            total_reconstructed_files=rec_count,
            matched_gt_files=matched_gt_count,
            exact_sha256_matches=exact_count,
            file_recall=recall,
            file_precision=precision,
            byte_recovery_ratio=byte_ratio,
            fragmented_reassembly_rate=frag_rate,
            pii_detection_recall=pii_recall,
            per_file_matches=per_file,
            caveats=caveats,
        )
