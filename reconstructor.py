"""File reassembly and format-specific structural integrity validation."""

from __future__ import annotations

import csv
import io
import json
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from models.schemas import FileSignatureType, Fragment, FragmentCluster
from recovery.entropy import byte_statistics
from recovery.fingerprint import sha256_hex

_EXT_MAP: Dict[FileSignatureType, str] = {
    FileSignatureType.JPEG: ".jpg",
    FileSignatureType.PNG: ".png",
    FileSignatureType.PDF: ".pdf",
    FileSignatureType.ZIP: ".zip",
    FileSignatureType.SQLITE: ".sqlite",
    FileSignatureType.JSON: ".json",
    FileSignatureType.CSV: ".csv",
    FileSignatureType.TEXT: ".txt",
    FileSignatureType.UNKNOWN: ".bin",
}


@dataclass
class ValidationResult:
    """Detailed output of format-specific structural verification."""

    refined_type: FileSignatureType
    structural_validity: float
    completeness: float
    corruption_estimate: float
    is_complete_structure: bool
    notes: List[str] = field(default_factory=list)


@dataclass
class ReconstructedArtifact:
    """In-memory + persisted candidate file prior to intelligence enrichment."""

    file_id: str
    cluster: FragmentCluster
    suggested_filename: str
    detected_type: FileSignatureType
    output_path: Path
    payload: bytes
    sha256: str
    fragments: List[Fragment]
    validation: ValidationResult


class FileReconstructor:
    """Reassembles fragment clusters into files and validates structural integrity."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()

    def reconstruct_all(
        self,
        raw_image: bytes,
        fragments: List[Fragment],
        clusters: List[FragmentCluster],
        run_id: str,
    ) -> List[ReconstructedArtifact]:
        """Reconstruct and validate all clusters, writing candidate files to recovered/<run_id>/."""
        frag_by_id: Dict[str, Fragment] = {f.fragment_id: f for f in fragments}
        out_dir = self.settings.recovered_dir / run_id
        out_dir.mkdir(parents=True, exist_ok=True)

        artifacts: List[ReconstructedArtifact] = []
        for idx, cluster in enumerate(clusters, start=1):
            cluster_frags = [frag_by_id[fid] for fid in cluster.fragment_ids if fid in frag_by_id]
            if not cluster_frags:
                continue

            parts: List[bytes] = []
            for f_idx, frag in enumerate(cluster_frags):
                chunk = raw_image[frag.offset_start : frag.offset_end]
                # Preserve line break when joining non-adjacent text fragments if needed
                if (
                    f_idx > 0
                    and cluster.dominant_type in (FileSignatureType.TEXT, FileSignatureType.CSV)
                    and parts[-1]
                    and not parts[-1].endswith((b"\n", b" "))
                    and chunk
                    and not chunk.startswith((b"\n", b" "))
                ):
                    parts.append(b"\n")
                parts.append(chunk)

            payload = b"".join(parts)
            validation = self.validate_payload(payload, cluster.dominant_type, cluster_frags)

            ext = _EXT_MAP.get(validation.refined_type, ".bin")
            file_id = f"rec_{idx:04d}"
            suggested_filename = f"{file_id}_{validation.refined_type.value.lower()}{ext}"
            out_path = out_dir / suggested_filename
            out_path.write_bytes(payload)

            artifacts.append(
                ReconstructedArtifact(
                    file_id=file_id,
                    cluster=cluster,
                    suggested_filename=suggested_filename,
                    detected_type=validation.refined_type,
                    output_path=out_path,
                    payload=payload,
                    sha256=sha256_hex(payload),
                    fragments=cluster_frags,
                    validation=validation,
                )
            )

        return artifacts

    def validate_payload(
        self,
        payload: bytes,
        expected_type: FileSignatureType,
        fragments: List[Fragment],
    ) -> ValidationResult:
        """Dispatch to real format-specific structural validator."""
        if expected_type == FileSignatureType.PNG:
            return self._validate_png(payload, fragments)
        if expected_type == FileSignatureType.JPEG:
            return self._validate_jpeg(payload, fragments)
        if expected_type == FileSignatureType.PDF:
            return self._validate_pdf(payload, fragments)
        if expected_type == FileSignatureType.ZIP:
            return self._validate_zip(payload, fragments)
        if expected_type == FileSignatureType.SQLITE:
            return self._validate_sqlite(payload, fragments)
        if expected_type in (FileSignatureType.JSON, FileSignatureType.CSV, FileSignatureType.TEXT):
            return self._validate_text_family(payload, expected_type, fragments)
        return self._validate_unknown(payload, fragments)

    def _validate_png(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        notes: List[str] = []
        has_sig = payload.startswith(b"\x89PNG\r\n\x1a\n")
        has_iend = b"IEND\xaeB`\x82" in payload
        if not has_sig:
            notes.append("Missing PNG 8-byte signature header.")
        if not has_iend:
            notes.append("Missing PNG IEND terminator chunk.")

        valid_chunks = 0
        total_chunks = 0
        crc_failures = 0
        seen_ihdr = False
        seen_idat = False
        parsed_bytes = 8 if has_sig else 0

        if has_sig:
            pos = 8
            while pos + 12 <= len(payload):
                length = struct.unpack(">I", payload[pos : pos + 4])[0]
                chunk_type = payload[pos + 4 : pos + 8]
                if not all(65 <= b <= 90 or 97 <= b <= 122 for b in chunk_type):
                    notes.append(f"Invalid PNG chunk tag at offset {pos}.")
                    break
                total_chunks += 1
                chunk_end = pos + 12 + length
                if chunk_end > len(payload):
                    notes.append(
                        f"Truncated PNG chunk {chunk_type.decode('ascii', errors='replace')} "
                        f"(expected {length} bytes)."
                    )
                    break
                chunk_data = payload[pos + 8 : pos + 8 + length]
                stored_crc = struct.unpack(">I", payload[pos + 8 + length : chunk_end])[0]
                calc_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
                if stored_crc == calc_crc:
                    valid_chunks += 1
                else:
                    crc_failures += 1
                    notes.append(
                        f"CRC mismatch in {chunk_type.decode('ascii', errors='replace')} chunk."
                    )
                if chunk_type == b"IHDR":
                    seen_ihdr = True
                elif chunk_type == b"IDAT":
                    seen_idat = True
                parsed_bytes = chunk_end
                pos = chunk_end
                if chunk_type == b"IEND":
                    break

        if total_chunks > 0:
            chunk_ratio = valid_chunks / total_chunks
        else:
            chunk_ratio = 0.0

        validity = 0.0
        if has_sig:
            validity += 0.25
        if seen_ihdr:
            validity += 0.20
        if seen_idat:
            validity += 0.15
        validity += 0.40 * chunk_ratio
        validity = round(min(1.0, max(0.0, validity)), 4)

        coverage = min(1.0, parsed_bytes / max(1, len(payload)))
        completeness = round(
            (0.35 if has_sig else 0.0) + (0.35 if has_iend else 0.0) + 0.30 * coverage,
            4,
        )
        corruption = round(
            min(1.0, (crc_failures / max(1, total_chunks)) * 0.6 + (1.0 - coverage) * 0.4),
            4,
        )
        is_complete = has_sig and has_iend and seen_ihdr and crc_failures == 0 and valid_chunks >= 2
        if is_complete:
            notes.append(f"Verified {valid_chunks}/{total_chunks} PNG chunks with valid CRC32.")

        return ValidationResult(
            refined_type=FileSignatureType.PNG,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=corruption,
            is_complete_structure=is_complete,
            notes=notes,
        )

    def _validate_jpeg(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        notes: List[str] = []
        has_soi = payload.startswith(b"\xff\xd8\xff")
        has_eoi = payload.endswith(b"\xff\xd9") or (b"\xff\xd9" in payload[-16:])
        if not has_soi:
            notes.append("Missing JPEG SOI marker (FFD8FF).")
        if not has_eoi:
            notes.append("Missing JPEG EOI marker (FFD9).")

        marker_hits = sum(
            1 for m in (b"\xff\xe0", b"\xff\xe1", b"\xff\xdb", b"\xff\xc0", b"\xff\xc4", b"\xff\xda") if m in payload
        )
        validity = round(
            min(1.0, (0.35 if has_soi else 0.0) + (0.25 if has_eoi else 0.0) + 0.40 * (marker_hits / 4.0)),
            4,
        )
        completeness = round((0.50 if has_soi else 0.0) + (0.50 if has_eoi else 0.0), 4)
        corruption = round(max(0.0, 1.0 - validity) * 0.7, 4)
        if marker_hits > 0:
            notes.append(f"Detected {marker_hits} standard JPEG segment markers.")
        return ValidationResult(
            refined_type=FileSignatureType.JPEG,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=corruption,
            is_complete_structure=has_soi and has_eoi and marker_hits >= 2,
            notes=notes,
        )

    def _validate_pdf(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        notes: List[str] = []
        has_header = payload.startswith(b"%PDF-")
        has_eof = b"%%EOF" in payload[-64:] or b"%%EOF" in payload
        obj_count = payload.count(b"obj")
        endobj_count = payload.count(b"endobj")
        has_xref = b"xref" in payload or b"/XRef" in payload
        has_trailer = b"trailer" in payload or b"/Root" in payload

        if not has_header:
            notes.append("Missing %PDF- header.")
        if not has_eof:
            notes.append("Missing %%EOF trailer marker; file may be truncated.")
        if not has_xref:
            notes.append("Missing cross-reference (xref) table.")

        obj_balance = (
            min(obj_count, endobj_count) / max(1, max(obj_count, endobj_count))
            if (obj_count or endobj_count)
            else 0.0
        )
        # Check unexpected binary garbage inside non-stream regions
        null_bytes = payload.count(0)
        null_ratio = null_bytes / max(1, len(payload))
        corruption_signals = 0.0
        if null_ratio > 0.08:
            corruption_signals += min(0.5, null_ratio * 2.0)
            notes.append(f"Elevated null-byte density ({null_ratio:.1%}) in PDF structure.")
        if obj_count != endobj_count:
            corruption_signals += 0.25
            notes.append(f"Unbalanced PDF objects: {obj_count} 'obj' vs {endobj_count} 'endobj'.")
        if not has_eof:
            corruption_signals += 0.20

        validity = round(
            min(
                1.0,
                (0.25 if has_header else 0.0)
                + (0.20 if has_eof else 0.0)
                + (0.20 if has_xref else 0.0)
                + (0.15 if has_trailer else 0.0)
                + 0.20 * obj_balance,
            ),
            4,
        )
        completeness = round(
            (0.35 if has_header else 0.0)
            + (0.35 if has_eof else 0.0)
            + (0.15 if has_xref else 0.0)
            + 0.15 * obj_balance,
            4,
        )
        corruption = round(min(1.0, corruption_signals), 4)
        is_complete = has_header and has_eof and has_xref and obj_balance >= 0.8 and corruption < 0.25
        if is_complete:
            notes.append(f"PDF structure verified ({obj_count} objects, xref, %%EOF).")

        return ValidationResult(
            refined_type=FileSignatureType.PDF,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=corruption,
            is_complete_structure=is_complete,
            notes=notes,
        )

    def _validate_zip(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        notes: List[str] = []
        has_local_hdr = payload.startswith(b"PK\x03\x04")
        has_eocd = b"PK\x05\x06" in payload
        bad_member = None
        entry_count = 0
        zip_valid = False

        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                entry_count = len(zf.namelist())
                bad_member = zf.testzip()
                zip_valid = bad_member is None and entry_count > 0
                if zip_valid:
                    notes.append(f"ZIP archive CRC verified across {entry_count} member(s).")
                elif bad_member:
                    notes.append(f"ZIP CRC error detected in member: {bad_member}.")
        except Exception as exc:
            notes.append(f"ZIP container parse failed: {type(exc).__name__}: {exc}")

        validity = 0.95 if zip_valid else round((0.35 if has_local_hdr else 0.0) + (0.25 if has_eocd else 0.0), 4)
        completeness = round((0.45 if has_local_hdr else 0.0) + (0.45 if has_eocd else 0.0) + (0.10 if zip_valid else 0.0), 4)
        corruption = 0.02 if zip_valid else round(0.45 if bad_member else 0.65, 4)

        return ValidationResult(
            refined_type=FileSignatureType.ZIP,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=corruption,
            is_complete_structure=zip_valid and has_local_hdr and has_eocd,
            notes=notes,
        )

    def _validate_sqlite(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        notes: List[str] = []
        has_magic = payload.startswith(b"SQLite format 3\x00")
        page_size_ok = False
        if len(payload) >= 100 and has_magic:
            page_size = struct.unpack(">H", payload[16:18])[0]
            if page_size == 1:
                page_size = 65536
            page_size_ok = page_size >= 512 and (page_size & (page_size - 1)) == 0
            notes.append(f"SQLite header page size: {page_size} bytes (valid={page_size_ok}).")
        else:
            notes.append("SQLite 100-byte database header is incomplete or missing magic.")

        validity = round((0.55 if has_magic else 0.0) + (0.45 if page_size_ok else 0.0), 4)
        completeness = round(min(1.0, len(payload) / 512.0) * (0.6 if has_magic else 0.2) + (0.4 if page_size_ok else 0.0), 4)
        corruption = round(1.0 - validity, 4) * 0.5
        return ValidationResult(
            refined_type=FileSignatureType.SQLITE,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=round(corruption, 4),
            is_complete_structure=has_magic and page_size_ok and len(payload) >= 512,
            notes=notes,
        )

    def _validate_text_family(
        self,
        payload: bytes,
        expected_type: FileSignatureType,
        fragments: List[Fragment],
    ) -> ValidationResult:
        notes: List[str] = []
        decoded = payload.decode("utf-8", errors="replace")
        replacement_chars = decoded.count("\ufffd")
        _, print_r, null_r = byte_statistics(payload)
        utf8_error_ratio = replacement_chars / max(1, len(decoded))
        corruption = round(min(1.0, utf8_error_ratio * 3.0 + null_r * 2.0 + max(0.0, 0.85 - print_r)), 4)

        has_head = any(f.has_header for f in fragments)
        has_foot = any(f.has_footer for f in fragments)
        refined_type = expected_type

        stripped = decoded.strip()
        # Try JSON validation if expected JSON or starts with '{'/'['
        if expected_type == FileSignatureType.JSON or stripped.startswith(("{", "[")):
            try:
                json.loads(stripped)
                refined_type = FileSignatureType.JSON
                notes.append("Valid JSON syntax verified via parser.")
                return ValidationResult(
                    refined_type=refined_type,
                    structural_validity=round(max(0.0, 1.0 - corruption), 4),
                    completeness=1.0 if has_head else 0.85,
                    corruption_estimate=corruption,
                    is_complete_structure=corruption < 0.15,
                    notes=notes,
                )
            except json.JSONDecodeError as exc:
                notes.append(f"JSON parse failed ({exc.msg} at char {exc.pos}).")
                if expected_type == FileSignatureType.JSON:
                    return ValidationResult(
                        refined_type=FileSignatureType.JSON,
                        structural_validity=0.42,
                        completeness=round((0.45 if stripped.startswith(("{", "[")) else 0.15) + (0.35 if stripped.endswith(("}", "]")) else 0.0), 4),
                        corruption_estimate=round(max(corruption, 0.25), 4),
                        is_complete_structure=False,
                        notes=notes,
                    )

        # Try CSV validation
        if expected_type == FileSignatureType.CSV:
            lines = [ln for ln in stripped.splitlines() if ln.strip()]
            try:
                rows = list(csv.reader(lines))
                col_counts = {len(r) for r in rows if r}
                consistent = len(col_counts) <= 2 and min(col_counts, default=0) >= 2
                notes.append(f"CSV rows parsed: {len(rows)}, column widths: {sorted(col_counts)}.")
                validity = 0.92 if consistent else 0.55
            except Exception as exc:
                notes.append(f"CSV parse warning: {exc}")
                validity = 0.45
            completeness = round((0.5 if has_head else 0.25) + (0.5 if has_foot else 0.35), 4)
            return ValidationResult(
                refined_type=FileSignatureType.CSV,
                structural_validity=round(max(0.0, validity - corruption * 0.5), 4),
                completeness=completeness,
                corruption_estimate=corruption,
                is_complete_structure=validity >= 0.85 and corruption < 0.15,
                notes=notes,
            )

        # Plain text
        validity = round(max(0.0, min(1.0, print_r - utf8_error_ratio * 2.0)), 4)
        completeness = round((0.45 if has_head else 0.20) + (0.45 if has_foot else 0.25) + (0.10 if len(fragments) >= 1 else 0.0), 4)
        notes.append(f"UTF-8 printable ratio {print_r:.1%}; replacement errors: {replacement_chars}.")
        return ValidationResult(
            refined_type=FileSignatureType.TEXT,
            structural_validity=validity,
            completeness=completeness,
            corruption_estimate=corruption,
            is_complete_structure=has_head and has_foot and corruption < 0.15,
            notes=notes,
        )

    def _validate_unknown(self, payload: bytes, fragments: List[Fragment]) -> ValidationResult:
        _, print_r, null_r = byte_statistics(payload)
        notes = [f"Unrecognized binary format ({len(payload)} bytes, printable={print_r:.1%})."]
        return ValidationResult(
            refined_type=FileSignatureType.UNKNOWN,
            structural_validity=0.25,
            completeness=0.30,
            corruption_estimate=round(min(1.0, 0.4 + null_r * 0.5), 4),
            is_complete_structure=False,
            notes=notes,
        )
