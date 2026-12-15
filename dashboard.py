"""Streamlit dashboard renderers for forensic evidence analysis and four-signal inspection.

Strictly isolated from evaluation/ground_truth except inside render_evaluation_tab,
which explicitly invokes the isolated evaluation package on user request.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from models.schemas import (
    FileSignatureType,
    PipelineRunResult,
    PriorityTier,
    ReconstructedFile,
    SensitivityLevel,
)


def render_entropy_and_overview(result: PipelineRunResult) -> None:
    """Render top-level KPIs, executive narrative, and disk entropy/fragment map."""
    high_crit = sum(
        1
        for f in result.reconstructed_files
        if f.sensitivity.level in (SensitivityLevel.HIGH, SensitivityLevel.CRITICAL)
    )
    p1_count = sum(1 for f in result.reconstructed_files if f.priority.tier == PriorityTier.P1_CRITICAL)
    complete_count = sum(1 for f in result.reconstructed_files if f.is_complete_structure)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Carved Fragments", result.total_fragments)
    c2.metric("Fragment Clusters", len(result.clusters))
    c3.metric("Reconstructed Files", f"{len(result.reconstructed_files)} ({complete_count} complete)")
    c4.metric("HIGH/CRITICAL Sensitivity", high_crit, delta=f"{p1_count} P1 Critical" if p1_count else None)
    c5.metric("Execution Time", f"{result.execution_time_sec:.3f}s")

    st.subheader("Executive Investigative Summary")
    st.info(result.executive_narrative)

    if result.warnings:
        with st.expander(f"Pipeline Warnings ({len(result.warnings)})", expanded=False):
            for w in result.warnings:
                st.warning(w)

    st.subheader("Disk Image Entropy Timeline & Carved Fragment Map")
    if not result.entropy_profile:
        st.caption("No entropy profile available for this image.")
        return

    offsets = [w.offset_start for w in result.entropy_profile]
    entropies = [w.shannon_entropy for w in result.entropy_profile]
    classifications = [w.classification for w in result.entropy_profile]

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=offsets,
            y=entropies,
            mode="lines+markers",
            name="Shannon Entropy (bits/byte)",
            text=classifications,
            hovertemplate="Offset: 0x%{x:X} (%{x})<br>Entropy: %{y:.2f}<br>Class: %{text}<extra></extra>",
        )
    )

    # Overlay carved fragment spans as shaded vertical bands
    palette = {
        FileSignatureType.PNG: "rgba(31, 119, 180, 0.22)",
        FileSignatureType.JPEG: "rgba(44, 160, 44, 0.22)",
        FileSignatureType.PDF: "rgba(214, 39, 40, 0.22)",
        FileSignatureType.ZIP: "rgba(148, 103, 189, 0.22)",
        FileSignatureType.JSON: "rgba(255, 127, 14, 0.22)",
        FileSignatureType.TEXT: "rgba(23, 190, 207, 0.22)",
        FileSignatureType.CSV: "rgba(188, 189, 34, 0.22)",
    }
    for frag in result.fragments:
        fig.add_vrect(
            x0=frag.offset_start,
            x1=frag.offset_end,
            fillcolor=palette.get(frag.detected_type, "rgba(127, 127, 127, 0.18)"),
            line_width=1,
            annotation_text=f"{frag.fragment_id} ({frag.detected_type.value})",
            annotation_position="top left",
        )

    fig.update_layout(
        xaxis_title="Byte Offset",
        yaxis_title="Shannon Entropy (0 - 8)",
        yaxis=dict(range=[0, 8.4]),
        height=380,
        margin=dict(l=20, r=20, t=30, b=20),
    )
    st.plotly_chart(fig, use_container_width=True)


def render_reconstructed_inspector(result: PipelineRunResult) -> None:
    """Render filterable reconstructed files table and detailed four-signal inspector."""
    if not result.reconstructed_files:
        st.warning("No candidate files were reconstructed from this image.")
        return

    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1:
        selected_types = st.multiselect(
            "Filter by Format",
            options=sorted({f.detected_type.value for f in result.reconstructed_files}),
            default=sorted({f.detected_type.value for f in result.reconstructed_files}),
        )
    with col_f2:
        selected_sens = st.multiselect(
            "Filter by Sensitivity",
            options=[s.value for s in SensitivityLevel],
            default=[s.value for s in SensitivityLevel],
        )
    with col_f3:
        selected_prio = st.multiselect(
            "Filter by Priority",
            options=[p.value for p in PriorityTier],
            default=[p.value for p in PriorityTier],
        )

    filtered: List[ReconstructedFile] = [
        f
        for f in result.reconstructed_files
        if f.detected_type.value in selected_types
        and f.sensitivity.level.value in selected_sens
        and f.priority.tier.value in selected_prio
    ]

    if not filtered:
        st.info("No reconstructed artifacts match the active filters.")
        return

    rows = []
    for f in filtered:
        rows.append(
            {
                "File ID": f.file_id,
                "Filename": f.suggested_filename,
                "Type": f.detected_type.value,
                "Size (B)": f.size_bytes,
                "Fragments": len(f.fragment_ids),
                "Complete": f.is_complete_structure,
                "Rel. Conf": f.scores.relationship_confidence,
                "Completeness": f.scores.completeness,
                "Validity": f.scores.structural_validity,
                "Corruption": f.scores.corruption_estimate,
                "Sensitivity": f.sensitivity.level.value,
                "Priority": f.priority.tier.value,
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.divider()
    label_map = {
        f"{f.file_id} | {f.suggested_filename} [{f.priority.tier.value} / {f.sensitivity.level.value}]": f
        for f in filtered
    }
    chosen_label = st.selectbox("Inspect Reconstructed Artifact", options=list(label_map.keys()))
    item = label_map[chosen_label]

    st.markdown(f"### Artifact: `{item.suggested_filename}`")
    st.caption(f"SHA-256: `{item.sha256}` | Output Path: `{item.output_path}`")

    # Four Isolated Signals (never collapsed into 1 score)
    st.markdown("#### Four-Signal Integrity Profile (Isolated Signals)")
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        st.metric("1. Relationship Confidence", f"{item.scores.relationship_confidence:.2f}")
        st.progress(item.scores.relationship_confidence)
        st.caption(item.scores.signal_explanations.get("relationship_confidence", ""))
    with s2:
        st.metric("2. Completeness", f"{item.scores.completeness:.2f}")
        st.progress(item.scores.completeness)
        st.caption(item.scores.signal_explanations.get("completeness", ""))
    with s3:
        st.metric("3. Structural Validity", f"{item.scores.structural_validity:.2f}")
        st.progress(item.scores.structural_validity)
        st.caption(item.scores.signal_explanations.get("structural_validity", ""))
    with s4:
        st.metric("4. Corruption Estimate", f"{item.scores.corruption_estimate:.2f}")
        st.progress(item.scores.corruption_estimate)
        st.caption(item.scores.signal_explanations.get("corruption_estimate", ""))

    col_left, col_right = st.columns([1.2, 1.0])
    with col_left:
        st.markdown("#### Investigative Narrative")
        st.write(item.narrative)

        st.markdown("#### Fragment Lineage & Validation Notes")
        offsets_desc = ", ".join(
            f"{fid} @ 0x{off[0]:X}-0x{off[1]:X}"
            for fid, off in zip(item.fragment_ids, item.fragment_offsets)
        )
        st.markdown(f"- **Fragments:** {offsets_desc}")
        for note in item.validation_notes:
            st.markdown(f"- {note}")
        for r in item.priority.rationale:
            st.markdown(f"- *Triage rationale:* {r}")

    with col_right:
        st.markdown("#### Sensitivity & Masked PII Findings")
        st.markdown(
            f"**Level:** `{item.sensitivity.level.value}` | "
            f"**Priority:** `{item.priority.tier.value}`"
        )
        for reason in item.sensitivity.risk_reasons:
            st.caption(reason)

        if item.sensitivity.findings:
            pii_df = pd.DataFrame(
                [
                    {
                        "Type": p.pii_type.value,
                        "Masked Value": p.masked_value,
                        "Confidence": p.confidence,
                        "Checksum": p.checksum_verified if p.checksum_verified is not None else "-",
                        "Context": p.context_snippet,
                    }
                    for p in item.sensitivity.findings
                ]
            )
            st.dataframe(pii_df, use_container_width=True, hide_index=True)
        else:
            st.caption("No PII or forensic keyword findings in this artifact.")

    # Preview & Download
    out_path = Path(item.output_path)
    if out_path.exists():
        raw_bytes = out_path.read_bytes()
        st.download_button(
            label=f"Download {item.suggested_filename}",
            data=raw_bytes,
            file_name=item.suggested_filename,
            mime="application/octet-stream",
        )
        with st.expander("Content Preview", expanded=False):
            if item.detected_type in (FileSignatureType.PNG, FileSignatureType.JPEG) and item.is_complete_structure:
                st.image(raw_bytes, caption=item.suggested_filename)
            elif item.detected_type in (FileSignatureType.TEXT, FileSignatureType.JSON, FileSignatureType.CSV):
                st.code(raw_bytes.decode("utf-8", errors="replace")[:4000])
            else:
                st.code(raw_bytes[:256].hex(" "))


def render_fragments_and_clusters(result: PipelineRunResult) -> None:
    """Render raw carved fragments and clustering graph table."""
    st.subheader(f"Carved Fragments ({len(result.fragments)})")
    if result.fragments:
        frag_rows = [
            {
                "ID": f.fragment_id,
                "Type": f.detected_type.value,
                "Offset Start": f"0x{f.offset_start:X} ({f.offset_start})",
                "Offset End": f"0x{f.offset_end:X} ({f.offset_end})",
                "Bytes": f.size_bytes,
                "Header": f.has_header,
                "Footer": f.has_footer,
                "Cont.": f.is_continuation,
                "Entropy": f.shannon_entropy,
                "Printable": f.printable_ratio,
                "SimHash": f.simhash_hex,
            }
            for f in result.fragments
        ]
        st.dataframe(pd.DataFrame(frag_rows), use_container_width=True, hide_index=True)

    st.subheader(f"Fragment Clusters ({len(result.clusters)})")
    if result.clusters:
        clus_rows = [
            {
                "Cluster ID": c.cluster_id,
                "Dominant Type": c.dominant_type.value,
                "Fragments": ", ".join(c.fragment_ids),
                "Similarity": c.centroid_similarity,
                "Method": c.relationship_method,
                "Rationale": c.rationale,
            }
            for c in result.clusters
        ]
        st.dataframe(pd.DataFrame(clus_rows), use_container_width=True, hide_index=True)

    if result.unclustered_fragment_ids:
        st.caption(f"Unclustered orphan fragments: {', '.join(result.unclustered_fragment_ids)}")


def render_evaluation_tab(result: PipelineRunResult) -> None:
    """Render isolated benchmark evaluation against dataset/ground_truth.json."""
    st.warning(
        "Evaluation Isolation Notice: The production recovery pipeline NEVER reads "
        "`dataset/ground_truth.json`. This tab invokes `evaluation/` strictly after "
        "reconstruction finishes to measure benchmark performance."
    )

    from evaluation.loader import GroundTruthLoader
    from evaluation.metrics import EvaluationHarness

    gt_path = GroundTruthLoader.DEFAULT_PATH
    if not gt_path.exists():
        st.info(
            "No `dataset/ground_truth.json` found. Run `python dataset/generate_benchmark.py` "
            "to generate the synthetic benchmark disk image and ground truth."
        )
        return

    if st.button("Run Isolated Ground-Truth Evaluation", type="primary"):
        loader = GroundTruthLoader()
        gt = loader.load(gt_path)
        harness = EvaluationHarness()
        report = harness.evaluate(result, gt)

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("File Recall", f"{report.file_recall:.1%}")
        m2.metric("File Precision", f"{report.file_precision:.1%}")
        m3.metric("Byte Recovery Ratio", f"{report.byte_recovery_ratio:.1%}")
        m4.metric(
            "Fragmented Reassembly",
            f"{report.fragmented_reassembly_rate:.1%}"
            if report.fragmented_reassembly_rate is not None
            else "N/A",
        )
        m5.metric(
            "PII Type Recall",
            f"{report.pii_detection_recall:.1%}"
            if report.pii_detection_recall is not None
            else "N/A",
        )

        st.markdown(
            f"**Image SHA-256 Match:** `{report.evidence_sha256_matches_gt}` | "
            f"**Exact SHA-256 Reconstructions:** {report.exact_sha256_matches}/{report.total_gt_files}"
        )

        rows = [
            {
                "GT ID": m.gt_id,
                "Logical File": m.logical_filename,
                "Expected Type": m.expected_type,
                "Matched File": m.matched_filename or "-",
                "Exact SHA256": m.exact_sha256_match,
                "Overlap": f"{m.offset_overlap_ratio:.1%}",
                "Frag. Reassembled": m.fragmented_reassembled if m.fragmented_reassembled is not None else "-",
                "Expected PII": ", ".join(m.expected_pii) or "-",
                "Detected PII": ", ".join(m.detected_pii) or "-",
                "Notes": m.notes,
            }
            for m in report.per_file_matches
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        for caveat in report.caveats:
            st.caption(f"Caveat: {caveat}")
