"""Fragment relationship scoring and clustering engine."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from ai.embeddings import LocalVectorEmbedder
from config.settings import AppSettings, get_settings
from models.schemas import FileSignatureType, Fragment, FragmentCluster
from recovery.fingerprint import cosine_similarity, simhash_similarity

_TEXT_TYPES = {FileSignatureType.TEXT, FileSignatureType.JSON, FileSignatureType.CSV}


class FragmentClusterer:
    """Clusters related fragments using structural, byte-profile, and semantic affinity."""

    def __init__(self, settings: Optional[AppSettings] = None) -> None:
        self.settings = settings or get_settings()
        self.embedder = LocalVectorEmbedder(dimensions=self.settings.embedding_dimensions)

    def cluster(self, fragments: List[Fragment]) -> Tuple[List[FragmentCluster], List[str]]:
        """Group fragments into FragmentCluster objects and return unclustered fragment IDs."""
        if not fragments:
            return [], []

        embeddings: Dict[str, List[float]] = {}
        if self.settings.enable_semantic_clustering:
            for frag in fragments:
                text_source = frag.extracted_strings_preview or frag.preview_text
                embeddings[frag.fragment_id] = self.embedder.embed_text(text_source)

        clusters: List[FragmentCluster] = []
        assigned: set[str] = set()
        unclustered: List[str] = []

        # 1. Complete header+footer standalone fragments form direct 1-fragment clusters
        for frag in fragments:
            if frag.has_header and frag.has_footer and not frag.is_continuation:
                assigned.add(frag.fragment_id)
                clusters.append(
                    FragmentCluster(
                        cluster_id=f"clus_{len(clusters) + 1:04d}",
                        dominant_type=frag.detected_type,
                        fragment_ids=[frag.fragment_id],
                        ordered_offsets=[[frag.offset_start, frag.offset_end]],
                        centroid_similarity=1.0,
                        relationship_method="complete_header_footer_boundary",
                        rationale=(
                            f"Fragment {frag.fragment_id} contains both start and end "
                            f"markers for {frag.detected_type.value}."
                        ),
                    )
                )

        # 2. Incomplete / continuation fragments: link headers to compatible tails/continuations
        remaining = [f for f in fragments if f.fragment_id not in assigned]
        headers = [f for f in remaining if f.has_header and not f.is_continuation]
        tails_and_mids = [f for f in remaining if f.fragment_id not in {h.fragment_id for h in headers}]

        for head in headers:
            if head.fragment_id in assigned:
                continue
            group = [head]
            assigned.add(head.fragment_id)
            best_sims: List[float] = []
            methods_used: set[str] = set()

            # Greedily attach best compatible continuations/footers
            candidates = sorted(
                [t for t in tails_and_mids if t.fragment_id not in assigned],
                key=lambda x: x.offset_start,
            )
            for cand in candidates:
                score, method = self._pair_affinity(head, cand, embeddings)
                if score >= self.settings.clustering_similarity_threshold:
                    group.append(cand)
                    assigned.add(cand.fragment_id)
                    best_sims.append(score)
                    methods_used.add(method)
                    if cand.has_footer:
                        break

            ordered = self._order_fragments(group)
            avg_sim = round(sum(best_sims) / len(best_sims), 4) if best_sims else 0.72
            method_str = "+".join(sorted(methods_used)) if methods_used else "partial_header_only"
            rationale = (
                f"Linked {len(ordered)} {head.detected_type.value} fragment(s) "
                f"via {method_str} (avg affinity {avg_sim:.2f})."
                if len(ordered) > 1
                else f"Partial {head.detected_type.value} header without matched continuation."
            )
            clusters.append(
                FragmentCluster(
                    cluster_id=f"clus_{len(clusters) + 1:04d}",
                    dominant_type=head.detected_type,
                    fragment_ids=[f.fragment_id for f in ordered],
                    ordered_offsets=[[f.offset_start, f.offset_end] for f in ordered],
                    centroid_similarity=avg_sim if len(ordered) > 1 else 0.65,
                    relationship_method=method_str,
                    rationale=rationale,
                )
            )

        # 3. Remaining unassigned fragments (e.g. standalone partial text or unknown blobs)
        leftover = [f for f in fragments if f.fragment_id not in assigned]
        for frag in leftover:
            if frag.detected_type == FileSignatureType.UNKNOWN and frag.size_bytes < 128:
                unclustered.append(frag.fragment_id)
                continue
            assigned.add(frag.fragment_id)
            clusters.append(
                FragmentCluster(
                    cluster_id=f"clus_{len(clusters) + 1:04d}",
                    dominant_type=frag.detected_type,
                    fragment_ids=[frag.fragment_id],
                    ordered_offsets=[[frag.offset_start, frag.offset_end]],
                    centroid_similarity=0.55,
                    relationship_method="orphan_fragment_recovery",
                    rationale=(
                        f"Orphaned {frag.detected_type.value} fragment recovered without "
                        f"a matching header/footer partner."
                    ),
                )
            )

        return clusters, unclustered

    def _pair_affinity(
        self,
        head: Fragment,
        cand: Fragment,
        embeddings: Dict[str, List[float]],
    ) -> Tuple[float, str]:
        """Compute structural + byte + semantic affinity between a header and candidate fragment."""
        # Exact binary type match where candidate is a complementary tail/continuation
        if head.detected_type == cand.detected_type and head.detected_type not in _TEXT_TYPES:
            hist_sim = cosine_similarity(head.byte_histogram_16, cand.byte_histogram_16)
            ent_diff = abs(head.shannon_entropy - cand.shannon_entropy)
            ent_sim = max(0.0, 1.0 - (ent_diff / 8.0))
            comp_bonus = 0.25 if (not head.has_footer and cand.has_footer) else 0.10
            order_bonus = 0.10 if cand.offset_start > head.offset_start else 0.0
            score = min(1.0, round(0.40 * hist_sim + 0.25 * ent_sim + comp_bonus + order_bonus, 4))
            return score, "structural_complement+byte_profile"

        # Text / JSON / CSV semantic + structural compatibility
        if head.detected_type in _TEXT_TYPES and cand.detected_type in _TEXT_TYPES:
            same_text_family = (
                head.detected_type == cand.detected_type
                or cand.detected_type == FileSignatureType.TEXT
            )
            if not same_text_family:
                return 0.0, "incompatible_text_format"

            hist_sim = cosine_similarity(head.byte_histogram_16, cand.byte_histogram_16)
            sh_sim = simhash_similarity(head.simhash_hex, cand.simhash_hex)
            sem_sim = 0.0
            if embeddings:
                sem_sim = self.embedder.cosine_similarity(
                    embeddings.get(head.fragment_id, []),
                    embeddings.get(cand.fragment_id, []),
                )
            comp_bonus = 0.20 if (not head.has_footer and (cand.is_continuation or cand.has_footer)) else 0.05
            if embeddings:
                score = round(0.45 * sem_sim + 0.25 * hist_sim + 0.10 * sh_sim + comp_bonus, 4)
                return min(1.0, score), "semantic_embedding+byte_profile"
            score = round(0.50 * hist_sim + 0.30 * sh_sim + comp_bonus, 4)
            return min(1.0, score), "byte_profile+simhash"

        return 0.0, "incompatible_types"

    @staticmethod
    def _order_fragments(group: List[Fragment]) -> List[Fragment]:
        """Order fragments: header first, continuations by offset, footer last."""
        def sort_key(f: Fragment) -> Tuple[int, int]:
            if f.has_header and not f.is_continuation:
                rank = 0
            elif f.has_footer and not f.has_header:
                rank = 2
            else:
                rank = 1
            return (rank, f.offset_start)

        return sorted(group, key=sort_key)
