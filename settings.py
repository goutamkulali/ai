"""Application settings, directory paths, carving signatures, and feature flags.

Strictly local-first configuration. Never references ground_truth.json.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, List


@dataclass(frozen=True)
class SignatureSpec:
    """Binary magic header/footer specification for file carving."""

    file_type: str
    extension: str
    header: bytes
    footer: bytes | None = None
    footer_trailing_bytes: int = 0
    max_carve_bytes: int = 10 * 1024 * 1024  # 10 MB cap per carved candidate
    is_text_based: bool = False


DEFAULT_SIGNATURES: List[SignatureSpec] = [
    SignatureSpec(
        file_type="JPEG",
        extension=".jpg",
        header=b"\xff\xd8\xff",
        footer=b"\xff\xd9",
        max_carve_bytes=15 * 1024 * 1024,
    ),
    SignatureSpec(
        file_type="PNG",
        extension=".png",
        header=b"\x89PNG\r\n\x1a\n",
        footer=b"IEND\xaeB`\x82",
        max_carve_bytes=15 * 1024 * 1024,
    ),
    SignatureSpec(
        file_type="PDF",
        extension=".pdf",
        header=b"%PDF-",
        footer=b"%%EOF",
        max_carve_bytes=25 * 1024 * 1024,
    ),
    SignatureSpec(
        file_type="ZIP",
        extension=".zip",
        header=b"PK\x03\x04",
        footer=b"PK\x05\x06",
        footer_trailing_bytes=18,
        max_carve_bytes=25 * 1024 * 1024,
    ),
    SignatureSpec(
        file_type="SQLITE",
        extension=".sqlite",
        header=b"SQLite format 3\x00",
        footer=None,
        max_carve_bytes=25 * 1024 * 1024,
    ),
]


DEFAULT_FORENSIC_KEYWORDS: Dict[str, List[str]] = {
    "identity_kyc": [
        "aadhaar",
        "uidai",
        "pan card",
        "permanent account",
        "passport",
        "kyc",
        "dob",
        "date of birth",
        "voter id",
    ],
    "financial": [
        "bank account",
        "ifsc",
        "swift",
        "iban",
        "salary",
        "invoice",
        "transaction",
        "ledger",
        "tax",
        "gstin",
    ],
    "credentials_secrets": [
        "password",
        "secret_key",
        "api_key",
        "private key",
        "token",
        "bearer",
        "ssh-rsa",
    ],
    "incident_legal": [
        "confidential",
        "restricted",
        "incident",
        "breach",
        "exfiltration",
        "evidence",
        "subpoena",
        "privileged",
    ],
}


@dataclass
class AppSettings:
    """Central configuration for the local recovery intelligence application."""

    base_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    sector_size: int = 512
    min_fragment_bytes: int = 48
    max_image_scan_bytes: int = 128 * 1024 * 1024  # 128 MB safety limit
    entropy_window_bytes: int = 512

    # Feature flags
    enable_semantic_clustering: bool = True
    enable_cache: bool = True
    enable_llm_narrative: bool = True
    llm_provider: str = "local"  # "local" | "ollama" | "openai_compatible"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"

    # Clustering & carving thresholds
    min_printable_text_ratio: float = 0.78
    max_null_run_gap: int = 32
    clustering_similarity_threshold: float = 0.56
    embedding_dimensions: int = 256

    signatures: List[SignatureSpec] = field(default_factory=lambda: list(DEFAULT_SIGNATURES))
    forensic_keywords: Dict[str, List[str]] = field(
        default_factory=lambda: {k: list(v) for k, v in DEFAULT_FORENSIC_KEYWORDS.items()}
    )

    @property
    def evidence_dir(self) -> Path:
        return self.base_dir / "evidence"

    @property
    def recovered_dir(self) -> Path:
        return self.base_dir / "recovered"

    @property
    def cache_dir(self) -> Path:
        return self.base_dir / "cache"

    @property
    def results_dir(self) -> Path:
        return self.base_dir / "results"

    def ensure_runtime_dirs(self) -> None:
        """Create required runtime directories if missing."""
        for directory in (
            self.evidence_dir,
            self.recovered_dir,
            self.cache_dir,
            self.results_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Return cached application settings and ensure runtime directories exist."""
    settings = AppSettings()
    settings.ensure_runtime_dirs()
    return settings
