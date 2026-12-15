"""Transparent analyst triage priority assessment."""

from __future__ import annotations

from typing import List

from models.schemas import (
    FourSignalScore,
    PriorityAssessment,
    PriorityTier,
    SensitivityAssessment,
    SensitivityLevel,
)


class PriorityAssessor:
    """Assigns P1-P4 investigative priority from Sensitivity + Four-Signal thresholds."""

    def assess(
        self,
        sensitivity: SensitivityAssessment,
        scores: FourSignalScore,
    ) -> PriorityAssessment:
        rationale: List[str] = []
        usable_structure = scores.structural_validity >= 0.55 and scores.completeness >= 0.50

        if sensitivity.level == SensitivityLevel.CRITICAL and usable_structure:
            tier = PriorityTier.P1_CRITICAL
            rank = 1
            rationale.append("CRITICAL sensitivity PII/secrets present in a structurally usable artifact.")
        elif sensitivity.level == SensitivityLevel.CRITICAL:
            tier = PriorityTier.P2_HIGH
            rank = 2
            rationale.append(
                "CRITICAL sensitivity indicators present, but artifact is partial/corrupted; "
                "manual forensic inspection advised."
            )
        elif sensitivity.level == SensitivityLevel.HIGH and usable_structure:
            tier = PriorityTier.P1_CRITICAL
            rank = 1
            rationale.append("HIGH sensitivity identifiers recovered with strong structural usability.")
        elif sensitivity.level in (SensitivityLevel.HIGH, SensitivityLevel.MODERATE):
            tier = PriorityTier.P2_HIGH if sensitivity.level == SensitivityLevel.HIGH else PriorityTier.P3_MEDIUM
            rank = 2 if tier == PriorityTier.P2_HIGH else 3
            rationale.append(
                f"{sensitivity.level.value} sensitivity evidence; review alongside four-signal metrics."
            )
        elif scores.structural_validity >= 0.80 and scores.completeness >= 0.80:
            tier = PriorityTier.P3_MEDIUM
            rank = 3
            rationale.append("LOW sensitivity, but intact file recovered for baseline context.")
        else:
            tier = PriorityTier.P4_LOW
            rank = 4
            rationale.append("LOW sensitivity and partial/damaged structure; low triage urgency.")

        if scores.corruption_estimate >= 0.35:
            rationale.append(
                f"Elevated corruption estimate ({scores.corruption_estimate:.2f}); "
                "treat extracted content cautiously."
            )

        return PriorityAssessment(tier=tier, triage_rank=rank, rationale=rationale)
