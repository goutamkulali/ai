"""Streamlit Web UI entry point for AI-Assisted Intelligent Data Recovery."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from config.settings import AppSettings, get_settings
from pipeline.orchestrator import RecoveryPipeline
from storage.persistence import ResultStorage
from visualization.dashboard import (
    render_entropy_and_overview,
    render_evaluation_tab,
    render_fragments_and_clusters,
    render_reconstructed_inspector,
)

st.set_page_config(
    page_title="Recovery Intelligence — Forensic Evidence Reconstruction",
    page_icon="🔍",
    layout="wide",
)


def main() -> None:
    base_settings = get_settings()
    storage = ResultStorage(base_settings)

    st.title("AI-Assisted Data Recovery & Digital Evidence Reconstruction")
    st.caption(
        "Local-first forensic carving, fragment clustering, structural validation, "
        "PII sensitivity triage, and isolated four-signal integrity scoring."
    )

    with st.sidebar:
        st.header("Evidence Input")
        evidence_files = sorted(
            [
                p
                for p in base_settings.evidence_dir.glob("*")
                if p.is_file() and p.suffix.lower() in (".dd", ".img", ".raw", ".bin")
            ]
        )
        uploaded = st.file_uploader(
            "Upload raw disk image (.dd, .raw, .img, .bin)",
            type=["dd", "raw", "img", "bin"],
        )

        selected_image: Path | None = None
        if uploaded is not None:
            dest = base_settings.evidence_dir / uploaded.name
            dest.write_bytes(uploaded.getvalue())
            selected_image = dest
            st.success(f"Saved upload to `evidence/{uploaded.name}`")
        elif evidence_files:
            chosen_name = st.selectbox(
                "Or select image from `evidence/`",
                options=[p.name for p in evidence_files],
            )
            selected_image = base_settings.evidence_dir / chosen_name
        else:
            st.info("Place a `.dd` image in `evidence/` or upload one above.")

        st.divider()
        st.header("Pipeline Settings")
        enable_semantic = st.checkbox("Enable Semantic Embedding Clustering", value=True)
        enable_cache = st.checkbox("Use Pipeline Cache", value=True)
        llm_mode = st.selectbox(
            "Narrative Provider",
            options=["local", "ollama"],
            index=0,
            help="Local deterministic works offline; Ollama uses localhost:11434 if running.",
        )

        run_clicked = st.button(
            "Run Recovery & Intelligence Pipeline",
            type="primary",
            disabled=selected_image is None,
            use_container_width=True,
        )

        st.divider()
        st.header("Saved Runs (`results/`)")
        saved_runs = storage.list_runs()
        if saved_runs:
            selected_run_name = st.selectbox(
                "Load persisted run",
                options=["(none)"] + [p.name for p in saved_runs],
            )
            if selected_run_name != "(none)" and not run_clicked:
                loaded = storage.load_run(base_settings.results_dir / selected_run_name)
                st.session_state["active_result"] = loaded

    if run_clicked and selected_image is not None:
        run_settings = AppSettings(
            base_dir=base_settings.base_dir,
            enable_semantic_clustering=enable_semantic,
            enable_cache=enable_cache,
            llm_provider=llm_mode,
        )
        pipeline = RecoveryPipeline(run_settings)
        progress_bar = st.progress(0.0, text="Starting pipeline...")

        def on_progress(stage: str, frac: float) -> None:
            progress_bar.progress(min(1.0, max(0.0, frac)), text=stage)

        result = pipeline.run(selected_image, use_cache=enable_cache, progress_cb=on_progress)
        progress_bar.empty()
        st.session_state["active_result"] = result

    active_result = st.session_state.get("active_result")
    if active_result is None:
        st.info(
            "Select an evidence `.dd` image in the sidebar and click **Run Recovery & Intelligence Pipeline** "
            "to inspect carved fragments, four-signal integrity scores, PII findings, and narratives."
        )
        return

    tab_overview, tab_files, tab_frags, tab_eval = st.tabs(
        [
            "Overview & Entropy Map",
            "Reconstructed Files & 4-Signal Inspector",
            "Carved Fragments & Clusters",
            "Isolated Benchmark Evaluation",
        ]
    )
    with tab_overview:
        render_entropy_and_overview(active_result)
    with tab_files:
        render_reconstructed_inspector(active_result)
    with tab_frags:
        render_fragments_and_clusters(active_result)
    with tab_eval:
        render_evaluation_tab(active_result)


if __name__ == "__main__":
    main()
