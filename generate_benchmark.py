"""Benchmark dataset generator creating sample_case_01.dd and ground_truth.json."""

from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Dict, List, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent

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


def _verhoeff_generate_digit(eleven_digits: str) -> str:
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(eleven_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(inv[c])


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_png_bytes(width: int = 32, height: int = 32) -> bytes:
    """Create a valid RGB PNG purely with zlib and struct."""
    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            raw_rows.extend(((x * 7) % 256, (y * 7) % 256, ((x + y) * 5) % 256))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )


def _make_zip_bytes(csv_content: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("employees_payroll.csv", csv_content)
    return buf.getvalue()


def _make_damaged_pdf_bytes() -> bytes:
    """Create a partially damaged PDF missing %%EOF with injected null-byte corruption."""
    body = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n"
        b"4 0 obj\n<< /Length 64 >>\nstream\n"
        b"BT /F1 12 Tf 72 720 Td (Confidential Incident Brief - Internal) Tj ET\n"
        b"endstream\nendobj\n"
        + (b"\x00" * 24)  # simulated sector damage (below 64-byte split threshold)
        + b"trailer\n<< /Root 1 0 R >>\n"
        # Intentionally truncated before %%EOF
    )
    return body


def build_sample_dataset(output_dir: Path | None = None) -> Tuple[Path, Path]:
    """Generate evidence/sample_case_01.dd and dataset/ground_truth.json deterministically."""
    root = output_dir or BASE_DIR
    evidence_dir = root / "evidence"
    dataset_dir = root / "dataset"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    dataset_dir.mkdir(parents=True, exist_ok=True)

    rng = random.Random(2026041)

    aadhaar_1 = "45123456789" + _verhoeff_generate_digit("45123456789")
    aadhaar_2 = "67234567891" + _verhoeff_generate_digit("67234567891")

    # 1. Fragmented KYC text report (2 non-contiguous parts)
    kyc_part1 = (
        f"REPORT: KYC Audit Extract - Case 2026-041\n"
        f"Subject: Ramesh Kumar | KYC Verification | Account Audit\n"
        f"Primary Aadhaar: {aadhaar_1[:4]} {aadhaar_1[4:8]} {aadhaar_1[8:]}\n"
        f"Tax Identifier PAN: ABCDE1234F\n"
        f"Audit notes for Ramesh Kumar KYC Verification indicate pending review"
    ).encode("utf-8")
    kyc_part2 = (
        f"continuation of KYC Verification for Ramesh Kumar: "
        f"contact +91 9876543210, email ramesh.kumar@example.in, "
        f"flag: confidential incident review."
    ).encode("utf-8")
    kyc_full = kyc_part1 + b"\n" + kyc_part2

    # 2. Fragmented PNG image (2 non-contiguous parts)
    png_full = _make_png_bytes(32, 32)
    split_idx = len(png_full) // 2
    png_part1 = png_full[:split_idx]
    png_part2 = png_full[split_idx:]

    # 3. Intact JSON incident log
    json_payload = json.dumps(
        {
            "incident_id": "INC-2026-041",
            "severity": "high",
            "source_ip": "192.168.14.88",
            "reporter_email": "soc.analyst@calmstack.local",
            "notes": "Suspicious exfiltration alert on workstation WS-09.",
        },
        indent=2,
    ).encode("utf-8")

    # 4. Damaged/truncated PDF
    pdf_damaged = _make_damaged_pdf_bytes()

    # 5. Intact ZIP containing sensitive payroll CSV
    csv_inside_zip = (
        "employee_id,name,aadhaar,pan,salary_inr\n"
        f"E101,Anita Verma,{aadhaar_2},PQRSX5678K,145000\n"
        "E102,Vikram Rao,Not Provided,LMNOP4321M,118000\n"
    )
    zip_full = _make_zip_bytes(csv_inside_zip)

    # Assemble 512-byte sector-aligned disk image with zero-filled and random noise gaps
    buf = bytearray()
    gt_files: List[Dict] = []

    def append_zero_sectors(count: int) -> None:
        buf.extend(b"\x00" * (512 * count))

    def append_noise_sectors(count: int) -> None:
        buf.extend(rng.randbytes(512 * count))

    def append_padded(chunk: bytes) -> Tuple[int, int]:
        start = len(buf)
        buf.extend(chunk)
        end = len(buf)
        rem = len(buf) % 512
        if rem != 0:
            buf.extend(b"\x00" * (512 - rem))
        return start, end

    # Layout on disk (fragmented order!)
    append_zero_sectors(2)
    kyc_p1_off = append_padded(kyc_part1)
    append_noise_sectors(2)
    append_zero_sectors(1)

    png_p1_off = append_padded(png_part1)
    append_zero_sectors(2)

    json_off = append_padded(json_payload)
    append_noise_sectors(1)
    append_zero_sectors(1)

    # Second fragment of KYC report placed far away
    kyc_p2_off = append_padded(kyc_part2)
    append_zero_sectors(2)

    # Damaged PDF
    pdf_off = append_padded(pdf_damaged)
    append_zero_sectors(2)

    # Second fragment of PNG placed after PDF
    png_p2_off = append_padded(png_part2)
    append_zero_sectors(2)

    # Sensitive ZIP archive
    zip_off = append_padded(zip_full)
    append_zero_sectors(3)

    image_bytes = bytes(buf)
    dd_path = evidence_dir / "sample_case_01.dd"
    dd_path.write_bytes(image_bytes)

    gt_files = [
        {
            "gt_id": "gt_01",
            "logical_filename": "kyc_audit_report.txt",
            "file_type": "TEXT",
            "sha256": _sha256(kyc_full),
            "byte_size": len(kyc_full),
            "is_fragmented": True,
            "is_corrupted_or_truncated": False,
            "fragment_offsets": [list(kyc_p1_off), list(kyc_p2_off)],
            "expected_pii_types": ["AADHAAR", "PAN", "EMAIL", "PHONE_IN"],
        },
        {
            "gt_id": "gt_02",
            "logical_filename": "evidence_diagram.png",
            "file_type": "PNG",
            "sha256": _sha256(png_full),
            "byte_size": len(png_full),
            "is_fragmented": True,
            "is_corrupted_or_truncated": False,
            "fragment_offsets": [list(png_p1_off), list(png_p2_off)],
            "expected_pii_types": [],
        },
        {
            "gt_id": "gt_03",
            "logical_filename": "incident_timeline.json",
            "file_type": "JSON",
            "sha256": _sha256(json_payload),
            "byte_size": len(json_payload),
            "is_fragmented": False,
            "is_corrupted_or_truncated": False,
            "fragment_offsets": [list(json_off)],
            "expected_pii_types": ["EMAIL", "IPV4"],
        },
        {
            "gt_id": "gt_04",
            "logical_filename": "damaged_brief.pdf",
            "file_type": "PDF",
            "sha256": _sha256(pdf_damaged),
            "byte_size": len(pdf_damaged),
            "is_fragmented": False,
            "is_corrupted_or_truncated": True,
            "fragment_offsets": [list(pdf_off)],
            "expected_pii_types": [],
        },
        {
            "gt_id": "gt_05",
            "logical_filename": "financial_export.zip",
            "file_type": "ZIP",
            "sha256": _sha256(zip_full),
            "byte_size": len(zip_full),
            "is_fragmented": False,
            "is_corrupted_or_truncated": False,
            "fragment_offsets": [list(zip_off)],
            "expected_pii_types": ["AADHAAR", "PAN"],
        },
    ]

    gt_doc = {
        "dataset_name": "calmstacks_sample_case_01",
        "image_filename": dd_path.name,
        "image_sha256": _sha256(image_bytes),
        "total_size_bytes": len(image_bytes),
        "notes": (
            "Synthetic benchmark disk image with fragmented TEXT and PNG files, "
            "intact JSON and ZIP artifacts, damaged/truncated PDF, and noise/zero gaps."
        ),
        "files": gt_files,
    }
    gt_path = dataset_dir / "ground_truth.json"
    gt_path.write_text(json.dumps(gt_doc, indent=2), encoding="utf-8")
    return dd_path, gt_path


if __name__ == "__main__":
    dd, gt = build_sample_dataset()
    print(f"Generated benchmark image: {dd} ({dd.stat().st_size} bytes)")
    print(f"Generated ground truth:    {gt}")
