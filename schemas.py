"""Strict Pydantic data contracts for the recovery and intelligence pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class FileSignatureType(str, Enum):
    """Supported forensic file formats and text categories."""

    JPEG = "JPEG"
    PNG = "PNG"
    PDF = "PDF"
    ZIP = "ZIP"
    SQLITE = "SQLITE"
    JSON = "JSON"
    CSV = "CSV"
    TEXT = "TEXT"
    UNKNOWN = "UNKNOWN"


class PIIType(str, Enum):
    """Supported sensitive entity and PII categories."""

    AADHAAR = "AADHAAR"
    PAN = "PAN"
    EMAIL = "EMAIL"
    PHONE_IN = "PHONE_IN"
    IPV4 = "IPV4"
    CREDIT_CARD_CANDIDATE = "CREDIT_CARD_CANDIDATE"
    KEYWORD_HIT = "KEYWORD_HIT"


class SensitivityLevel(str, Enum):
    """Assessed data sensitivity tier."""

    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PriorityTier(str, Enum):
    """Analyst triage priority tier."""

    P1_CRITICAL = "P1_CRITICAL"
    P2_HIGH = "P2_HIGH"
    P3_MEDIUM = "P3_MEDIUM"
    P4_LOW = "P4_LOW"


class EvidenceMetadata(BaseModel):
    """Metadata describing the ingested raw disk image or byte stream."""

    image_id: str
    filename: str
    file_path: str
    size_bytes: int = Field(ge=0)
    sha256: str
    sector_size: int = Field(default=512, gt=0)
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EntropyWindow(BaseModel):
    """Windowed Shannon entropy sample across the disk image."""

    offset_start: int = Field(ge=0)
    offset_end: int = Field(gt=0)
    shannon_entropy: float = Field(ge=0.0, le=8.0)
    null_ratio: float = Field(ge=0.0, le=1.0)
    printable_ratio: float = Field(ge=0.0, le=1.0)
    classification: str


class Fragment(BaseModel):
    """Carved byte fragment extracted from raw storage media."""

    fragment_id: str
    image_id: str
    offset_start: int = Field(ge=0)
    offset_end: int = Field(gt=0)
    size_bytes: int = Field(gt=0)
    detected_type: FileSignatureType = FileSignatureType.UNKNOWN
    has_header: bool = False
    has_footer: bool = False
    is_continuation: bool = False
    shannon_entropy: float = Field(ge=0.0, le=8.0)
    ascii_ratio: float = Field(ge=0.0, le=1.0)
    printable_ratio: float = Field(ge=0.0, le=1.0)
    null_ratio: float = Field(ge=0.0, le=1.0)
    byte_histogram_16: List[float] = Field(default_factory=list)
    simhash_hex: str
    raw_sha256: str
    preview_text: str = ""
    extracted_strings_preview: str = ""


class FragmentCluster(BaseModel):
    """Group of fragments hypothesized to belong to the same underlying file."""

    cluster_id: str
    dominant_type: FileSignatureType
    fragment_ids: List[str] = Field(min_length=1)
    ordered_offsets: List[List[int]] = Field(default_factory=list)
    centroid_similarity: float = Field(ge=0.0, le=1.0)
    relationship_method: str
    rationale: str


class FourSignalScore(BaseModel):
    """Four isolated integrity and reconstruction signals.

    Per architectural principles, these four signals are never collapsed
    into a single opaque composite score.
    """

    relationship_confidence: float = Field(ge=0.0, le=1.0)
    completeness: float = Field(ge=0.0, le=1.0)
    structural_validity: float = Field(ge=0.0, le=1.0)
    corruption_estimate: float = Field(ge=0.0, le=1.0)
    signal_explanations: Dict[str, str] = Field(default_factory=dict)


class PIIFinding(BaseModel):
    """Single masked PII or forensic keyword finding."""

    finding_id: str
    pii_type: PIIType
    masked_value: str
    relative_offset: int = Field(ge=0)
    confidence: float = Field(ge=0.0, le=1.0)
    checksum_verified: Optional[bool] = None
    context_snippet: str = ""


class SensitivityAssessment(BaseModel):
    """Sensitivity analysis derived from PII and keyword findings."""

    level: SensitivityLevel = SensitivityLevel.LOW
    pii_counts: Dict[str, int] = Field(default_factory=dict)
    findings: List[PIIFinding] = Field(default_factory=list)
    keywords_matched: List[str] = Field(default_factory=list)
    risk_reasons: List[str] = Field(default_factory=list)


class PriorityAssessment(BaseModel):
    """Transparent triage priority derived from sensitivity and the four signals."""

    tier: PriorityTier
    triage_rank: int = Field(ge=1)
    rationale: List[str] = Field(default_factory=list)


class ReconstructedFile(BaseModel):
    """Reassembled candidate file with validation, scoring, sensitivity, and narrative."""

    file_id: str
    cluster_id: str
    suggested_filename: str
    detected_type: FileSignatureType
    output_path: str
    size_bytes: int = Field(ge=0)
    sha256: str
    fragment_ids: List[str] = Field(default_factory=list)
    fragment_offsets: List[List[int]] = Field(default_factory=list)
    is_complete_structure: bool = False
    validation_notes: List[str] = Field(default_factory=list)
    scores: FourSignalScore
    sensitivity: SensitivityAssessment
    priority: PriorityAssessment
    narrative: str = ""


class PipelineRunResult(BaseModel):
    """Top-level persisted result of analyzing a raw storage image."""

    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    config_hash: str
    evidence: EvidenceMetadata
    entropy_profile: List[EntropyWindow] = Field(default_factory=list)
    total_fragments: int = Field(ge=0)
    fragments: List[Fragment] = Field(default_factory=list)
    clusters: List[FragmentCluster] = Field(default_factory=list)
    reconstructed_files: List[ReconstructedFile] = Field(default_factory=list)
    unclustered_fragment_ids: List[str] = Field(default_factory=list)
    executive_narrative: str = ""
    warnings: List[str] = Field(default_factory=list)
    execution_time_sec: float = Field(ge=0.0)
