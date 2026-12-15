"""PII and forensic keyword detection with masking and Verhoeff Aadhaar validation."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from models.schemas import FileSignatureType, PIIFinding, PIIType
from recovery.fingerprint import extract_printable_strings

# Verhoeff tables for Indian Aadhaar 12-digit checksum verification
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_check(number_str: str) -> bool:
    """Validate an Aadhaar-length numeric string using the Verhoeff checksum."""
    digits = re.sub(r"\D", "", number_str)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_generate_digit(eleven_digits: str) -> str:
    """Compute the 12th Verhoeff check digit for an 11-digit prefix (useful for testing/datasets)."""
    _inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(eleven_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_inv[c])


def _luhn_check(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_AADHAAR_RE = re.compile(r"\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b")
_PAN_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
_PAN_ENTITY_CODES = set("ABCFGHLJPTF")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_IN_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?([6-9]\d{9})(?!\d)")
_IPV4_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b")
_CC_RE = re.compile(r"\b((?:\d{4}[\s-]?){3}\d{4})\b")


def _mask_aadhaar(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    return f"XXXX-XXXX-{digits[-4:]}"


def _mask_pan(raw: str) -> str:
    return f"{raw[:3]}XX****{raw[-1]}"


def _mask_email(raw: str) -> str:
    local, domain = raw.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def _mask_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    return f"+91-XXXXXX{digits[-4:]}"


def _mask_cc(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    return f"XXXX-XXXX-XXXX-{digits[-4:]}"


def _mask_snippet(snippet: str, raw_secret: str, masked: str) -> str:
    return snippet.replace(raw_secret, masked).replace("\n", " ").strip()


class PIIDetector:
    """Scans reconstructed payloads and embedded strings for Indian/global PII & keywords."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()

    def scan(
        self,
        payload: bytes,
        file_type: FileSignatureType,
    ) -> Tuple[List[PIIFinding], List[str]]:
        """Return (findings, matched_keywords) from payload content."""
        searchable_text = self._extract_searchable_text(payload, file_type)
        if not searchable_text:
            return [], []

        findings: List[PIIFinding] = []
        seen_keys: set[Tuple[str, str, int]] = set()
        counter = 0

        def add_finding(
            pii_type: PIIType,
            raw_val: str,
            masked_val: str,
            offset: int,
            confidence: float,
            checksum_verified: Optional[bool] = None,
        ) -> None:
            nonlocal counter
            key = (pii_type.value, masked_val, offset // 24)
            if key in seen_keys:
                return
            seen_keys.add(key)
            counter += 1
            ctx_start = max(0, offset - 25)
            ctx_end = min(len(searchable_text), offset + len(raw_val) + 25)
            snippet = _mask_snippet(searchable_text[ctx_start:ctx_end], raw_val, masked_val)
            findings.append(
                PIIFinding(
                    finding_id=f"pii_{counter:04d}",
                    pii_type=pii_type,
                    masked_value=masked_val,
                    relative_offset=offset,
                    confidence=confidence,
                    checksum_verified=checksum_verified,
                    context_snippet=snippet,
                )
            )

        # 1. Aadhaar
        for m in _AADHAAR_RE.finditer(searchable_text):
            raw = m.group(1)
            verified = verhoeff_check(raw)
            ctx = searchable_text[max(0, m.start() - 30) : min(len(searchable_text), m.end() + 30)].lower()
            has_aadhaar_ctx = any(k in ctx for k in ("aadhaar", "uidai", "uid", "kyc"))
            if verified or has_aadhaar_ctx:
                conf = 0.96 if verified else 0.72
                add_finding(
                    PIIType.AADHAAR,
                    raw,
                    _mask_aadhaar(raw),
                    m.start(),
                    conf,
                    checksum_verified=verified,
                )

        # 2. PAN (official entity code OR explicit PAN/tax context)
        for m in _PAN_RE.finditer(searchable_text):
            raw = m.group(1)
            is_official_entity = raw[3] in _PAN_ENTITY_CODES
            ctx = searchable_text[max(0, m.start() - 30) : min(len(searchable_text), m.end() + 30)].lower()
            has_pan_ctx = any(k in ctx for k in ("pan", "tax", "permanent account", "kyc", "aadhaar"))
            if is_official_entity or has_pan_ctx:
                conf = 0.94 if is_official_entity else 0.80
                add_finding(PIIType.PAN, raw, _mask_pan(raw), m.start(), conf, checksum_verified=None)

        # 3. Credit Card candidates (Luhn checked)
        for m in _CC_RE.finditer(searchable_text):
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            if _luhn_check(digits):
                add_finding(
                    PIIType.CREDIT_CARD_CANDIDATE,
                    raw,
                    _mask_cc(raw),
                    m.start(),
                    0.88,
                    checksum_verified=True,
                )

        # 4. Email
        for m in _EMAIL_RE.finditer(searchable_text):
            raw = m.group(1)
            add_finding(PIIType.EMAIL, raw, _mask_email(raw), m.start(), 0.95)

        # 5. Indian Phone
        for m in _PHONE_IN_RE.finditer(searchable_text):
            raw = m.group(1)
            # Avoid overlapping with already-detected 12/16-digit Aadhaar/CC numbers
            if any(abs(f.relative_offset - m.start()) <= 6 and f.pii_type in (PIIType.AADHAAR, PIIType.CREDIT_CARD_CANDIDATE) for f in findings):
                continue
            add_finding(PIIType.PHONE_IN, raw, _mask_phone(raw), m.start(), 0.85)

        # 6. IPv4
        for m in _IPV4_RE.finditer(searchable_text):
            raw = m.group(1)
            add_finding(PIIType.IPV4, raw, raw, m.start(), 0.80)

        # 7. Forensic Keywords
        lowered = searchable_text.lower()
        matched_keywords: List[str] = []
        for category, words in self.settings.forensic_keywords.items():
            for kw in words:
                pos = lowered.find(kw)
                if pos != -1:
                    label = f"{category}:{kw}"
                    if label not in matched_keywords:
                        matched_keywords.append(label)
                        add_finding(
                            PIIType.KEYWORD_HIT,
                            kw,
                            label,
                            pos,
                            0.85,
                        )

        return findings, matched_keywords

    def _extract_searchable_text(self, payload: bytes, file_type: FileSignatureType) -> str:
        """Extract UTF-8 text or printable ASCII strings (including readable ZIP members)."""
        if not payload:
            return ""
        if file_type in (FileSignatureType.TEXT, FileSignatureType.JSON, FileSignatureType.CSV):
            return payload.decode("utf-8", errors="replace")

        chunks: List[str] = []
        if file_type == FileSignatureType.ZIP:
            try:
                with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                    for name in zf.namelist()[:20]:
                        try:
                            member_bytes = zf.read(name)[:256 * 1024]
                            chunks.append(extract_printable_strings(member_bytes, max_chars=8000))
                        except Exception:
                            continue
            except Exception:
                pass

        chunks.append(extract_printable_strings(payload, max_chars=16000))
        return "\n".join(c for c in chunks if c)
