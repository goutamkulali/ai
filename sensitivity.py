"""Sensitivity classification derived from PII findings and forensic keywords."""

from __future__ import annotations

from collections import Counter
from typing import List

from models.schemas import PIIFinding, PIIType, SensitivityAssessment, SensitivityLevel


class SensitivityAssessor:
    """Aggregates PII and keyword detections into transparent sensitivity levels."""

    def assess(
        self,
        findings: List[PIIFinding],
        keywords_matched: List[str],
    ) -> SensitivityAssessment:
        counts = Counter(f.pii_type.value for f in findings)
        aadhaar_count = counts.get(PIIType.AADHAAR.value, 0)
        pan_count = counts.get(PIIType.PAN.value, 0)
        cc_count = counts.get(PIIType.CREDIT_CARD_CANDIDATE.value, 0)
        email_count = counts.get(PIIType.EMAIL.value, 0)
        phone_count = counts.get(PIIType.PHONE_IN.value, 0)
        cred_kw = [k for k in keywords_matched if k.startswith("credentials_secrets:")]
        incident_kw = [k for k in keywords_matched if k.startswith("incident_legal:")]

        risk_reasons: List[str] = []
        high_impact_ids = aadhaar_count + pan_count + cc_count

        if high_impact_ids >= 2 or (high_impact_ids >= 1 and (cred_kw or email_count + phone_count >= 1)):
            level = SensitivityLevel.CRITICAL
            risk_reasons.append(
                f"Detected {high_impact_ids} high-impact identifier(s) "
                f"(Aadhaar={aadhaar_count}, PAN={pan_count}, Card={cc_count}) with corroborating context."
            )
        elif high_impact_ids >= 1 or cred_kw:
            level = SensitivityLevel.HIGH
            if high_impact_ids >= 1:
                risk_reasons.append(
                    f"Detected sensitive government/financial ID(s): "
                    f"Aadhaar={aadhaar_count}, PAN={pan_count}, Card={cc_count}."
                )
            if cred_kw:
                risk_reasons.append(f"Detected credential/secret keyword(s): {', '.join(cred_kw)}.")
        elif email_count + phone_count >= 2 or incident_kw or len(keywords_matched) >= 2:
            level = SensitivityLevel.MODERATE
            risk_reasons.append(
                f"Detected contact PII (Email={email_count}, Phone={phone_count}) "
                f"or forensic keywords ({len(keywords_matched)})."
            )
        else:
            level = SensitivityLevel.LOW
            risk_reasons.append("No high-risk PII or restricted forensic keywords observed.")

        return SensitivityAssessment(
            level=level,
            pii_counts=dict(counts),
            findings=findings,
            keywords_matched=keywords_matched,
            risk_reasons=risk_reasons,
        )
