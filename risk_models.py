"""نماذج تقييم CloudGuard.

هذا نموذج مخصص لـ CloudGuard، وليس تصنيفًا رسميًا من NIST أو CVSS أو OWASP أو Checkov.
"""
from dataclasses import dataclass, field
from typing import Optional

COMPLETE = "COMPLETE"
INCOMPLETE = "INCOMPLETE"

# أوزان العوامل (مجموعها 100)
FACTOR_WEIGHTS = {
    "exposure": 35,
    "impact": 30,
    "data_sensitivity": 20,
    "exploitability": 15,
}


@dataclass
class FactorAssessment:
    name: str
    value: Optional[int]   # من 0 إلى 3، أو None = UNKNOWN ولا تُعامل كصفر أبدًا
    reason: str            # سبب اختيار الدرجة
    evidence: str          # الدليل من ملف IaC أو من القاعدة الداخلية
    source: str            # terraform_config | internal_rule | user_tag | none
    confidence: str        # HIGH | MEDIUM | LOW | NONE
    contributing_rules: list = field(default_factory=list)
    rule_details: list = field(default_factory=list)
    rating_source_rule: Optional[str] = None
    interpretation: Optional[str] = None
    effective_state: Optional[str] = None


@dataclass
class ResourceAssessment:
    resource: str
    factors: dict
    score: Optional[int]
    level: Optional[str]
    status: str
    unknown_factors: list
    resource_scope: str = "resource"
    cap_applied: bool = False
    cap_reason: str = ""
