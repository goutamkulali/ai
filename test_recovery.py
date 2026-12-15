"""Unit tests for entropy, fingerprinting, carving, clustering, and reconstruction."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from config.settings import AppSettings
from models.schemas import FileSignatureType
from recovery.carver import RawDiskCarver
from recovery.clusterer import FragmentClusterer
from recovery.entropy import byte_statistics, compute_entropy_profile, shannon_entropy
from recovery.fingerprint import compute_simhash, simhash_similarity
from recovery.reconstructor import FileReconstructor


def _build_valid_png() -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 24, 24, 8, 2, 0, 0, 0)
    raw = b"".join(
        bytes([0] + [((x * 13 + y * 29) % 256) for x in range(24 * 3)])
        for y in range(24)
    )
    idat = zlib.compress(raw)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def test_entropy_and_statistics() -> None:
    zeros = b"\x00" * 512
    assert shannon_entropy(zeros) == 0.0
    ascii_r, print_r, null_r = byte_statistics(zeros)
    assert ascii_r == 1.0
    assert print_r == 0.0
    assert null_r == 1.0

    text = b"Hello forensic world! " * 25
    ent = shannon_entropy(text)
    assert 3.0 < ent < 5.5
    profile = compute_entropy_profile(zeros + text, window_size=512)
    assert len(profile) >= 2
    assert profile[0].classification == "zero_filled"


def test_simhash_similarity() -> None:
    a = b"Subject: Ramesh Kumar KYC Verification Document Part One"
    b = b"Subject: Ramesh Kumar KYC Verification Document Part Two"
    c = bytes(range(256))
    h_a = compute_simhash(a)
    h_b = compute_simhash(b)
    h_c = compute_simhash(c)
    assert simhash_similarity(h_a, h_b) > simhash_similarity(h_a, h_c)


def test_fragmented_png_carve_cluster_and_validate(tmp_path: Path) -> None:
    png = _build_valid_png()
    part1 = png[: len(png) // 2]
    part2 = png[len(png) // 2 :]
    raw_disk = (b"\x00" * 512) + part1 + (b"\x00" * 512) + part2 + (b"\x00" * 512)

    settings = AppSettings(base_dir=tmp_path)
    carver = RawDiskCarver(settings)
    frags = carver.carve(raw_disk, image_id="img_test")
    assert len(frags) == 2
    assert frags[0].detected_type == FileSignatureType.PNG
    assert frags[0].has_header is True and frags[0].has_footer is False
    assert frags[1].has_header is False and frags[1].has_footer is True

    clusterer = FragmentClusterer(settings)
    clusters, unclustered = clusterer.cluster(frags)
    assert len(clusters) == 1
    assert len(clusters[0].fragment_ids) == 2
    assert unclustered == []

    reconstructor = FileReconstructor(settings)
    artifacts = reconstructor.reconstruct_all(raw_disk, frags, clusters, run_id="test_run")
    assert len(artifacts) == 1
    art = artifacts[0]
    assert art.payload == png
    assert art.validation.is_complete_structure is True
    assert art.validation.structural_validity >= 0.95
    assert art.validation.corruption_estimate == 0.0


def test_corrupted_png_crc_detected(tmp_path: Path) -> None:
    png = bytearray(_build_valid_png())
    # Flip a byte inside IDAT payload to break CRC32
    idat_idx = png.find(b"IDAT")
    png[idat_idx + 6] ^= 0xFF

    settings = AppSettings(base_dir=tmp_path)
    reconstructor = FileReconstructor(settings)
    res = reconstructor.validate_payload(bytes(png), FileSignatureType.PNG, [])
    assert res.is_complete_structure is False
    assert res.corruption_estimate > 0.0
    assert any("CRC mismatch" in n for n in res.notes)
