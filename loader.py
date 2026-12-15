"""Isolated ground-truth dataset loader."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from pydantic import BaseModel, Field


class GroundTruthFile(BaseModel):
    """Single known source file embedded inside a benchmark disk image."""

    gt_id: str
    logical_filename: str
    file_type: str
    sha256: str
    byte_size: int = Field(ge=0)
    is_fragmented: bool = False
    is_corrupted_or_truncated: bool = False
    fragment_offsets: List[List[int]] = Field(default_factory=list)
    expected_pii_types: List[str] = Field(default_factory=list)


class GroundTruthDataset(BaseModel):
    """Schema for dataset/ground_truth.json."""

    dataset_name: str
    image_filename: str
    image_sha256: str
    total_size_bytes: int = Field(ge=0)
    notes: str = ""
    files: List[GroundTruthFile] = Field(default_factory=list)


class GroundTruthLoader:
    """Loads ground truth strictly for isolated benchmark evaluation."""

    DEFAULT_PATH = Path(__file__).resolve().parent.parent / "dataset" / "ground_truth.json"

    def load(self, path: Optional[Path | str] = None) -> GroundTruthDataset:
        target = Path(path) if path else self.DEFAULT_PATH
        if not target.exists():
            raise FileNotFoundError(f"Ground truth file not found: {target}")
        return GroundTruthDataset.model_validate_json(target.read_text(encoding="utf-8"))
