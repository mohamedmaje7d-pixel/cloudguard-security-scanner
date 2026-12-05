"""محرك تقييم المخاطر السياقي لـ CloudGuard.

نموذج مخصص لـ CloudGuard، مستوحى من مفاهيم NIST SP 800-30 وCVSS وOWASP،
وليس تصنيفًا رسميًا من أي منها.
"""
from typing import Optional

from risk_models import (
    COMPLETE,
    INCOMPLETE,
    FACTOR_WEIGHTS,
    FactorAssessment,
    ResourceAssessment,
)
from risk_rules import RULES

# قابلة للتعديل: حدود المستويات وقاعدة السقف
CONFIG = {
    "thresholds": [(75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW")],
    "cap_enabled": True,
    "cap_level": "MEDIUM",
}

# A score cap is allowed only when the caller supplies explicit, auditable
# evidence that the resource is restricted to internal access. Checkov's
# failure list alone cannot establish that condition.

LEVEL_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Direct means a finding directly supports a configuration fact. It does not
# mean effective AWS access or a real-world attack was verified.
EVIDENCE_ROLES = {
    "exposure": {
        "CKV_AWS_20": "direct",
        "CKV_AWS_57": "direct",
        "CKV2_AWS_6": "supporting",
    },
    "impact": {"CKV_AWS_20": "direct", "CKV_AWS_57": "direct"},
    "exploitability": {"CKV_AWS_20": "direct", "CKV_AWS_57": "direct"},
}


def level_for(score: int) -> str:
    for minimum, label in CONFIG["thresholds"]:
        if score >= minimum:
            return label
    return "LOW"


def _aggregate(name: str, rule_ids: list) -> FactorAssessment:
    """Select the highest factor rating with deterministic evidence provenance."""
    rule_details = []
    for rid in sorted(set(rule_ids)):
        profile = RULES.get(rid)
        if profile is None:
            continue
        rated = getattr(profile, name)
        if rated is None:
            continue
        rule_details.append({
            "rule_id": rid,
            "value": rated[0],
            "reason": rated[1],
            "confidence": rated[2],
            "finding_status": "FAILED",
            "evidence_role": EVIDENCE_ROLES.get(name, {}).get(rid, "supporting"),
            "evidence_description": profile.checkov_description,
        })

    if not rule_details:
        return FactorAssessment(
            name=name,
            value=None,
            reason="No supported rule provides a rating for this factor.",
            evidence="No factor evidence available.",
            source="none",
            confidence="NONE",
        )

    role_order = {"direct": 0, "supporting": 1}
    rule_details.sort(key=lambda item: (
        -item["value"],
        role_order.get(item["evidence_role"], 2),
        item["rule_id"],
    ))
    best = rule_details[0]
    return FactorAssessment(
        name=name,
        value=best["value"],
        reason=best["reason"],
        evidence=f"Failed Checkov finding {best['rule_id']}",
        source="internal_rule",
        confidence=best["confidence"],
        contributing_rules=[item["rule_id"] for item in rule_details],
        rule_details=rule_details,
        rating_source_rule=best["rule_id"],
    )

def _sensitivity(value: Optional[int]) -> FactorAssessment:
    if value is None:
        return FactorAssessment(
            name="data_sensitivity",
            value=None,
            reason="Data classification was not evaluated or was unavailable; sensitivity is not inferred.",
            evidence="Data classification was not evaluated or was unavailable.",
            source="none",
            confidence="NONE",
        )
    return FactorAssessment(
        name="data_sensitivity",
        value=value,
        reason="A data classification was explicitly supplied.",
        evidence="data_classification input",
        source="user_tag",
        confidence="HIGH",
    )

def _score(factors: dict) -> Optional[int]:
    """الصيغة: مجموع (الدرجة × الوزن) ÷ (مجموع الأوزان المتاحة × 3) × 100."""
    known = {n: f for n, f in factors.items() if f.value is not None}
    if not known:
        return None
    weight_sum = sum(FACTOR_WEIGHTS[n] for n in known)
    weighted = sum(f.value * FACTOR_WEIGHTS[n] for n, f in known.items())
    return round(weighted / (weight_sum * 3) * 100)


def assess_resource(
    resource: str,
    rule_ids: list,
    data_sensitivity: Optional[int] = None,
    internal_exposure_evidence: Optional[str] = None,
    resource_scope: str = "resource",
) -> ResourceAssessment:
    factors = {
        "exposure": _aggregate("exposure", rule_ids),
        "impact": _aggregate("impact", rule_ids),
        "data_sensitivity": _sensitivity(data_sensitivity),
        "exploitability": _aggregate("exploitability", rule_ids),
    }
    factors["exposure"].interpretation = (
        "Potential configuration exposure only; effective AWS public accessibility was not evaluated."
    )
    factors["exposure"].effective_state = "NOT_EVALUATED"

    # Do not infer internal exposure from a missing finding. The integration
    # currently has no authoritative internal-network evidence source, so this
    # is populated only when an explicit evidence string is provided.
    if internal_exposure_evidence and factors["exposure"].value in (None, 0):
        factors["exposure"] = FactorAssessment(
            name="exposure",
            value=0,
            reason="Internal/restricted exposure is explicitly confirmed.",
            evidence=internal_exposure_evidence,
            source="confirmed_internal_evidence",
            confidence="HIGH",
            interpretation="Internal/restricted exposure is confirmed by explicit evidence.",
            effective_state="INTERNAL_RESTRICTED",
        )

    unknown = [n for n, f in factors.items() if f.value is None]
    status = INCOMPLETE if unknown else COMPLETE

    score = _score(factors)
    level = level_for(score) if score is not None else None

    cap_applied = False
    cap_reason = ""
    exposure = factors["exposure"]
    if (
        CONFIG["cap_enabled"]
        and level is not None
        and LEVEL_ORDER.index(level) > LEVEL_ORDER.index(CONFIG["cap_level"])
        and exposure.value == 0
        and exposure.confidence == "HIGH"
        and exposure.source == "confirmed_internal_evidence"
    ):
        level = CONFIG["cap_level"]
        cap_applied = True
        cap_reason = (
            "تم تطبيق سقف MEDIUM لأن التعرض مؤكد كمحدود داخليًا. "
            "هذا قرار داخلي لـ CloudGuard."
        )

    return ResourceAssessment(
        resource=resource,
        factors=factors,
        score=score,
        level=level,
        status=status,
        unknown_factors=unknown,
        resource_scope=resource_scope,
        cap_applied=cap_applied,
        cap_reason=cap_reason,
    )
