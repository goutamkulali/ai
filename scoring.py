"""Four-Signal Integrity Scoring Engine.

Strictly preserves four separate, independently explained signals:
1. relationship_confidence
2. completeness
3. structural_validity
4. corruption_estimate
"""

from __future__ import annotations

from models.schemas import FourSignalScore, FragmentCluster
from recovery.reconstructor import ValidationResult


class FourSignalScorer:
    """Builds a FourSignalScore without collapsing signals into a single metric."""

    def score(
        self,
        cluster: FragmentCluster,
        validation: ValidationResult,
    ) -> FourSignalScore:
        rel_conf = round(max(0.0, min(1.0, cluster.centroid_similarity)), 4)
        completeness = round(max(0.0, min(1.0, validation.completeness)), 4)
        validity = round(max(0.0, min(1.0, validation.structural_validity)), 4)
        corruption = round(max(0.0, min(1.0, validation.corruption_estimate)), 4)

        explanations = {
            "relationship_confidence": (
                f"{rel_conf:.2f} via {cluster.relationship_method} across "
                f"{len(cluster.fragment_ids)} fragment(s)."
            ),
            "completeness": (
                f"{completeness:.2f} based on header/footer presence and payload coverage "
                f"(complete_structure={validation.is_complete_structure})."
            ),
            "structural_validity": (
                f"{validity:.2f} from {validation.refined_type.value} parser/header checks."
            ),
            "corruption_estimate": (
                f"{corruption:.2f} estimated byte/chunk/encoding damage ratio."
            ),
        }

        return FourSignalScore(
            relationship_confidence=rel_conf,
            completeness=completeness,
            structural_validity=validity,
            corruption_estimate=corruption,
            signal_explanations=explanations,
        )
