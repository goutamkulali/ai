"""Raw disk image (.dd) and byte stream fragment carver.

Strictly isolated from evaluation/ and ground_truth.json.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from config.settings import AppSettings, SignatureSpec, get_settings
from models.schemas import FileSignatureType, Fragment
from recovery.entropy import byte_statistics, shannon_entropy
from recovery.fingerprint import (
    byte_histogram_16,
    compute_simhash,
    extract_printable_strings,
    sha256_hex,
)

_NULL_GAP_BINARY = b"\x00" * 64
_NON_PRINTABLE_BURST_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\xff]{16,}")
_NULL_RUN_TEXT_RE = re.compile(rb"\x00{16,}")


def _merge_intervals(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not intervals:
        return []
    sorted_iv = sorted(intervals)
    merged = [sorted_iv[0]]
    for start, end in sorted_iv[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _complement_intervals(total_len: int, claimed: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    merged = _merge_intervals(claimed)
    unclaimed: List[Tuple[int, int]] = []
    cursor = 0
    for start, end in merged:
        if cursor < start:
            unclaimed.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < total_len:
        unclaimed.append((cursor, total_len))
    return unclaimed


def _classify_text_fragment(text: str) -> Tuple[FileSignatureType, bool, bool, bool]:
    """Return (detected_type, has_header, has_footer, is_continuation) for text bytes."""
    stripped = text.strip()
    if not stripped:
        return FileSignatureType.TEXT, False, False, False

    # JSON heuristics
    looks_json_start = stripped.startswith("{") or stripped.startswith("[")
    looks_json_end = stripped.endswith("}") or stripped.endswith("]")
    has_json_kv = bool(re.search(r'"[A-Za-z0-9_.-]+"\s*:', stripped))
    if looks_json_start or (has_json_kv and ('"' in stripped)):
        has_header = looks_json_start
        has_footer = looks_json_end
        is_cont = not has_header
        return FileSignatureType.JSON, has_header, has_footer, is_cont

    # CSV heuristics
    lines = [ln for ln in stripped.splitlines() if ln.strip()]
    if len(lines) >= 2:
        comma_counts = [ln.count(",") for ln in lines[:6]]
        if min(comma_counts) >= 2 and max(comma_counts) - min(comma_counts) <= 1:
            first_line = lines[0].lower()
            has_header = not any(ch.isdigit() for ch in first_line.split(",")[0])
            return FileSignatureType.CSV, has_header, True, not has_header

    # Generic text heuristics
    first_char = stripped[0]
    first_line = lines[0] if lines else ""
    starts_with_heading = (
        first_line.startswith("#")
        or first_line.startswith("===")
        or first_line.startswith("---")
        or first_line.upper().startswith(("REPORT", "CASE", "INCIDENT", "KYC", "SUBJECT", "LOG"))
        or first_char.isupper()
    )
    ends_cleanly = stripped.endswith((".", "!", "?", "]", "}", "EOF", "---")) or stripped.endswith(
        tuple("0123456789")
    )
    is_continuation = first_char.islower() or first_char in (",", ";", ")", "]", "}")
    return FileSignatureType.TEXT, starts_with_heading and not is_continuation, ends_cleanly, is_continuation


class RawDiskCarver:
    """Carves binary signature fragments and text/structured fragments from raw bytes."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()

    def carve(self, data: bytes, image_id: str) -> List[Fragment]:
        """Carve ordered Fragment objects from a raw byte image."""
        if not data:
            return []

        scan_data = data[: self.settings.max_image_scan_bytes]
        claimed_intervals: List[Tuple[int, int]] = []
        raw_hits: List[Tuple[int, int, FileSignatureType, bool, bool, bool]] = []

        # 1. Header-driven binary signature carving
        header_positions: List[Tuple[int, SignatureSpec]] = []
        for spec in self.settings.signatures:
            idx = 0
            while True:
                pos = scan_data.find(spec.header, idx)
                if pos == -1:
                    break
                header_positions.append((pos, spec))
                idx = pos + len(spec.header)

        header_positions.sort(key=lambda item: item[0])
        all_headers = [pos for pos, _ in header_positions]

        for pos, spec in header_positions:
            if any(s <= pos < e for s, e in claimed_intervals):
                continue

            limit_end = min(len(scan_data), pos + spec.max_carve_bytes)
            # Find next header after this one to prevent swallowing adjacent files
            next_header = limit_end
            for h_pos in all_headers:
                if h_pos > pos + len(spec.header):
                    next_header = min(next_header, h_pos)
                    break

            search_end = next_header
            null_gap_pos = scan_data.find(_NULL_GAP_BINARY, pos + len(spec.header), search_end)

            footer_pos = -1
            if spec.footer:
                footer_search_limit = null_gap_pos if null_gap_pos != -1 else search_end
                footer_pos = scan_data.find(spec.footer, pos + len(spec.header), footer_search_limit)

            if footer_pos != -1 and spec.footer:
                end = self._compute_footer_end(scan_data, footer_pos, spec, search_end)
                has_footer = True
            elif null_gap_pos != -1:
                end = null_gap_pos
                has_footer = False
            else:
                end = self._trim_trailing_nulls(scan_data, pos, search_end)
                has_footer = spec.footer is None

            if end - pos >= self.settings.min_fragment_bytes:
                sig_type = FileSignatureType(spec.file_type)
                raw_hits.append((pos, end, sig_type, True, has_footer, False))
                claimed_intervals.append((pos, end))

        # 2. Orphaned footer-driven carving (e.g. fragmented tail of PNG/PDF/JPEG/ZIP)
        for spec in self.settings.signatures:
            if not spec.footer:
                continue
            idx = 0
            while True:
                f_pos = scan_data.find(spec.footer, idx)
                if f_pos == -1:
                    break
                idx = f_pos + len(spec.footer)
                end = self._compute_footer_end(scan_data, f_pos, spec, len(scan_data))
                if any(s <= f_pos < e for s, e in claimed_intervals):
                    continue

                # Walk backward to preceding claimed interval or large null run
                prev_claimed_end = 0
                for s, e in claimed_intervals:
                    if e <= f_pos:
                        prev_claimed_end = max(prev_claimed_end, e)

                window = scan_data[prev_claimed_end:f_pos]
                last_null_gap = window.rfind(_NULL_GAP_BINARY)
                if last_null_gap != -1:
                    start = prev_claimed_end + last_null_gap + len(_NULL_GAP_BINARY)
                    while start < f_pos and scan_data[start] == 0:
                        start += 1
                else:
                    # Align to sector boundary or start after preceding claimed data
                    start = prev_claimed_end
                    while start < f_pos and scan_data[start] == 0:
                        start += 1

                # Skip leading high-entropy random noise sectors if sector-aligned
                start = self._advance_past_noise_sectors(scan_data, start, f_pos, spec.file_type)

                if end - start >= self.settings.min_fragment_bytes:
                    sig_type = FileSignatureType(spec.file_type)
                    raw_hits.append((start, end, sig_type, False, True, True))
                    claimed_intervals.append((start, end))

        # 3. Unclaimed regions: carve text/JSON/CSV and structural binary continuations
        unclaimed = _complement_intervals(len(scan_data), claimed_intervals)
        for u_start, u_end in unclaimed:
            region = scan_data[u_start:u_end]
            self._carve_unclaimed_region(region, u_start, raw_hits)

        # Sort by offset and materialize Fragment models
        raw_hits.sort(key=lambda item: item[0])
        fragments: List[Fragment] = []
        for idx, (start, end, ftype, has_header, has_footer, is_cont) in enumerate(raw_hits, start=1):
            chunk = scan_data[start:end]
            ent = shannon_entropy(chunk)
            ascii_r, print_r, null_r = byte_statistics(chunk)
            hist16 = byte_histogram_16(chunk)
            simhash_hex = compute_simhash(chunk)
            strings_preview = extract_printable_strings(chunk, max_chars=900)
            preview_text = strings_preview[:240]

            fragments.append(
                Fragment(
                    fragment_id=f"frag_{idx:04d}",
                    image_id=image_id,
                    offset_start=start,
                    offset_end=end,
                    size_bytes=len(chunk),
                    detected_type=ftype,
                    has_header=has_header,
                    has_footer=has_footer,
                    is_continuation=is_cont,
                    shannon_entropy=ent,
                    ascii_ratio=ascii_r,
                    printable_ratio=print_r,
                    null_ratio=null_r,
                    byte_histogram_16=hist16,
                    simhash_hex=simhash_hex,
                    raw_sha256=sha256_hex(chunk),
                    preview_text=preview_text,
                    extracted_strings_preview=strings_preview,
                )
            )

        return fragments

    @staticmethod
    def _compute_footer_end(
        data: bytes, footer_pos: int, spec: SignatureSpec, limit: int
    ) -> int:
        assert spec.footer is not None
        end = footer_pos + len(spec.footer) + spec.footer_trailing_bytes
        if spec.file_type == "ZIP" and footer_pos + 22 <= len(data):
            comment_len = int.from_bytes(data[footer_pos + 20 : footer_pos + 22], "little")
            end = footer_pos + 22 + comment_len
        return min(limit, len(data), end)

    def _trim_trailing_nulls(self, data: bytes, start: int, end: int) -> int:
        cur = end
        while cur > start and data[cur - 1] == 0:
            cur -= 1
        return cur

    def _advance_past_noise_sectors(
        self, data: bytes, start: int, limit: int, file_type: str
    ) -> int:
        """Advance past obvious high-entropy random noise sectors preceding an orphaned footer."""
        sector = self.settings.sector_size
        cur = start
        # Only trim sector-by-sector if we have multiple sectors and high random noise
        while cur + sector <= limit:
            sec = data[cur : cur + sector]
            ent = shannon_entropy(sec)
            _, print_r, null_r = byte_statistics(sec)
            has_struct_marker = (
                (file_type == "PNG" and (b"IDAT" in sec or b"IEND" in sec or b"PLTE" in sec))
                or (file_type == "PDF" and (b"obj" in sec or b"stream" in sec or b"%%EOF" in sec))
                or (file_type == "ZIP" and b"PK\x01\x02" in sec)
            )
            if has_struct_marker:
                break
            if null_r > 0.90 or (ent > 7.75 and print_r < 0.25):
                cur += sector
            else:
                break
        return cur

    def _carve_unclaimed_region(
        self,
        region: bytes,
        base_offset: int,
        out_hits: List[Tuple[int, int, FileSignatureType, bool, bool, bool]],
    ) -> None:
        """Scan unclaimed byte span for text/JSON/CSV blocks."""
        # Split on long null runs first
        pos = 0
        for match in _NULL_RUN_TEXT_RE.finditer(region):
            if match.start() > pos:
                self._extract_text_segments(region[pos : match.start()], base_offset + pos, out_hits)
            pos = match.end()
        if pos < len(region):
            self._extract_text_segments(region[pos:], base_offset + pos, out_hits)

    def _extract_text_segments(
        self,
        segment: bytes,
        base_offset: int,
        out_hits: List[Tuple[int, int, FileSignatureType, bool, bool, bool]],
    ) -> None:
        """Split a non-null segment on binary noise bursts and emit valid text fragments."""
        pos = 0
        spans: List[Tuple[int, int]] = []
        for m in _NON_PRINTABLE_BURST_RE.finditer(segment):
            if m.start() > pos:
                spans.append((pos, m.start()))
            pos = m.end()
        if pos < len(segment):
            spans.append((pos, len(segment)))

        for s_start, s_end in spans:
            sub = segment[s_start:s_end]
            # Trim leading/trailing control/null bytes
            lead = 0
            while lead < len(sub) and (sub[lead] < 32 and sub[lead] not in (9, 10, 13)):
                lead += 1
            trail = len(sub)
            while trail > lead and (sub[trail - 1] < 32 and sub[trail - 1] not in (9, 10, 13)):
                trail -= 1
            trimmed = sub[lead:trail]
            if len(trimmed) < self.settings.min_fragment_bytes:
                continue

            _, print_r, null_r = byte_statistics(trimmed)
            if print_r < self.settings.min_printable_text_ratio or null_r > 0.15:
                continue

            text = trimmed.decode("utf-8", errors="replace")
            ftype, has_header, has_footer, is_cont = _classify_text_fragment(text)
            abs_start = base_offset + s_start + lead
            abs_end = base_offset + s_start + trail
            out_hits.append((abs_start, abs_end, ftype, has_header, has_footer, is_cont))
