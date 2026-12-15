"""Analyst-friendly investigative narrative generator.

Adheres strictly to evidence-grounded reporting:
- Reports exact observed offsets, fragment counts, and four isolated signals.
- Never fabricates 100% recovery, suspect attribution, or legal certification.
"""

from __future__ import annotations

from typing import List, Optional

from ai.llm_provider import BaseLLMProvider, get_llm_provider
from config.settings import AppSettings, get_settings
from models.schemas import (
    EvidenceMetadata,
    PriorityTier,
    ReconstructedFile,
    SensitivityLevel,
)


class NarrativeGenerator:
    """Synthesizes per-file and case-level investigative narratives."""

    def __init__(
        self,
        settings: Optional[AppSettings] = None,
        provider: Optional[BaseLLMProvider] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.provider = provider or get_llm_provider(self.settings)

    def generate_file_narrative(self, item: ReconstructedFile) -> str:
        """Create an analyst narrative for a single reconstructed candidate file."""
        offsets_str = ", ".join(f"0x{s:X}-0x{e:X}" for s, e in item.fragment_offsets) or "unknown"
        pii_summary = (
            ", ".join(f"{k}={v}" for k, v in sorted(item.sensitivity.pii_counts.items()))
            if item.sensitivity.pii_counts
            else "none detected"
        )
        action_hint = self._recommended_action(item)

        deterministic = (
            f"Candidate `{item.suggested_filename}` ({item.detected_type.value}, {item.size_bytes} bytes) "
            f"was reconstructed from {len(item.fragment_ids)} carved fragment(s) at byte range(s) [{offsets_str}]. "
            f"Four-signal profile: relationship confidence={item.scores.relationship_confidence:.2f}, "
            f"completeness={item.scores.completeness:.2f}, "
            f"structural validity={item.scores.structural_validity:.2f}, "
            f"corruption estimate={item.scores.corruption_estimate:.2f}. "
            f"Sensitivity is assessed as {item.sensitivity.level.value} (findings: {pii_summary}); "
            f"triage priority is {item.priority.tier.value}. "
            f"{action_hint}"
        )

        if not self.settings.enable_llm_narrative or self.provider.provider_name == "local_deterministic":
            return deterministic

        prompt = (
            "You are a digital forensics assistant. Summarize the following factual artifact findings "
            "in 3-4 concise sentences. Do NOT claim 100% recovery, suspect attribution, or courtroom "
            "certification. Preserve all four signals separately.\n\n"
            f"Facts:\n{deterministic}\nValidation notes: {'; '.join(item.validation_notes)}"
        )
        return self.provider.generate(prompt, deterministic)

    def generate_executive_narrative(
        self,
        evidence: EvidenceMetadata,
        total_fragments: int,
        files: List[ReconstructedFile],
        unclustered_ids: List[str],
        warnings: List[str],
    ) -> str:
        """Create a case-level summary across all recovered artifacts."""
        critical_or_high = [
            f
            for f in files
            if f.sensitivity.level in (SensitivityLevel.CRITICAL, SensitivityLevel.HIGH)
        ]
        p1_files = [f for f in files if f.priority.tier == PriorityTier.P1_CRITICAL]
        complete_count = sum(1 for f in files if f.is_complete_structure)
        partial_count = len(files) - complete_count

        deterministic = (
            f"Analyzed evidence `{evidence.filename}` ({evidence.size_bytes} bytes, SHA-256 {evidence.sha256[:12]}...). "
            f"Carved {total_fragments} candidate fragment(s) and reconstructed {len(files)} artifact(s) "
            f"({complete_count} structurally complete, {partial_count} partial/damaged; "
            f"{len(unclustered_ids)} unclustered orphan fragment(s)). "
            f"Sensitive content triage identified {len(critical_or_high)} HIGH/CRITICAL sensitivity artifact(s) "
            f"and {len(p1_files)} P1_CRITICAL priority item(s). "
            "Note: Carved reconstructions represent best-effort heuristic recovery from raw byte streams "
            "and require analyst verification prior to evidentiary reliance."
        )
        if warnings:
            deterministic += f" Warnings observed: {'; '.join(warnings[:3])}."

        if not self.settings.enable_llm_narrative or self.provider.provider_name == "local_deterministic":
            return deterministic

        prompt = (
            "Summarize this local digital forensics run in 4 concise sentences for an analyst. "
            "Do not make attribution claims or 100% recovery claims.\n\n"
            f"Summary facts:\n{deterministic}"
        )
        return self.provider.generate(prompt, deterministic)

    @staticmethod
    def _recommended_action(item: ReconstructedFile) -> str:
        if item.scores.corruption_estimate >= 0.35:
            return (
                "Recommended next step: inspect raw fragment boundaries in hex/text view due to "
                "elevated corruption estimate before relying on extracted fields."
            )
        if item.priority.tier == PriorityTier.P1_CRITICAL:
            return (
                "Recommended next step: prioritize immediate analyst review and redact/handle "
                "detected PII under incident data-handling controls."
            )
        if not item.is_complete_structure:
            return (
                "Recommended next step: review unallocated gaps for missing header/footer sectors "
                "if full file reconstruction is required."
            )
        return "Recommended next step: verify artifact contents against case timeline context."
