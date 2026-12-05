from risk_engine import assess_resource, level_for
from risk_models import INCOMPLETE
from risk_rules import RuleProfile
from risk_rules import RULES

TEST_TF_RULES = [
    "CKV_AWS_20", "CKV2_AWS_6", "CKV_AWS_18", "CKV_AWS_21",
    "CKV2_AWS_62", "CKV2_AWS_61", "CKV_AWS_144", "CKV_AWS_145",
]


def test_test_tf_is_incomplete_without_sensitivity():
    r = assess_resource("aws_s3_bucket.example", TEST_TF_RULES)
    assert r.status == INCOMPLETE
    assert r.unknown_factors == ["data_sensitivity"]


def test_public_read_gives_exposure_3():
    r = assess_resource("b", ["CKV_AWS_20"])
    assert r.factors["exposure"].value == 3


def test_high_evidence_confidence_does_not_verify_effective_public_access():
    r = assess_resource("b", ["CKV_AWS_20"])
    exposure = r.factors["exposure"]

    assert exposure.value == 3
    assert exposure.confidence == "HIGH"
    assert exposure.effective_state == "NOT_EVALUATED"
    assert "Potential configuration exposure only" in exposure.interpretation
    assert "not evaluated" in exposure.interpretation
    assert r.score == 88


def test_missing_public_access_block_is_not_proof_of_exposure():
    r = assess_resource("b", ["CKV2_AWS_6"])
    assert r.factors["exposure"].value == 1
    assert r.factors["impact"].value is None
    assert r.factors["exposure"].effective_state == "NOT_EVALUATED"
    assert "does not establish public access" in r.factors["exposure"].reason


def test_unknown_factor_is_not_treated_as_zero():
    r = assess_resource("b", ["CKV_AWS_18"])
    assert r.factors["exposure"].value is None
    assert "exposure" in r.unknown_factors


def test_test_tf_score_is_88_critical():
    r = assess_resource("aws_s3_bucket.example", TEST_TF_RULES)
    assert r.score == 88
    assert r.level == "CRITICAL"


def test_public_read_is_direct_configuration_evidence():
    r = assess_resource("bucket.example", ["CKV2_AWS_6", "CKV_AWS_20"])
    exposure = r.factors["exposure"]
    details = {item["rule_id"]: item for item in exposure.rule_details}

    assert exposure.rating_source_rule == "CKV_AWS_20"
    assert details["CKV_AWS_20"]["evidence_role"] == "direct"
    assert details["CKV2_AWS_6"]["evidence_role"] == "supporting"
    assert exposure.effective_state == "NOT_EVALUATED"


def test_tied_factor_evidence_is_deterministic_across_rule_orders():
    rule_ids = ["CKV_AWS_20", "CKV_AWS_145", "CKV_AWS_18", "CKV_AWS_21"]
    first = assess_resource("b", rule_ids)
    second = assess_resource("b", list(reversed(rule_ids)))

    assert first.factors["impact"].value == second.factors["impact"].value == 2
    assert first.factors["impact"].rating_source_rule == "CKV_AWS_20"
    assert second.factors["impact"].rating_source_rule == "CKV_AWS_20"
    assert first.factors["exposure"].rating_source_rule == second.factors["exposure"].rating_source_rule


def test_unknown_sensitivity_says_classification_was_not_evaluated():
    r = assess_resource("b", ["CKV_AWS_18"])
    sensitivity = r.factors["data_sensitivity"]

    assert sensitivity.value is None
    assert sensitivity.evidence == "Data classification was not evaluated or was unavailable."
    assert "tag" not in sensitivity.evidence.lower()
    assert "data_sensitivity" in r.unknown_factors


def test_ckv_aws_19_has_no_unsupported_impact_profile():
    r = assess_resource("b", ["CKV_AWS_19"])
    assert r.factors["impact"].value is None


def test_impact_rationales_do_not_confuse_missing_controls_with_incidents():
    assert RULES["CKV2_AWS_6"].impact is None
    assert "does not establish data exposure" in RULES["CKV_AWS_18"].impact[1]
    assert "other backups are not evaluated" in RULES["CKV_AWS_21"].impact[1]
    assert "KMS-based encryption" in RULES["CKV_AWS_145"].impact[1]
    assert "may still protect objects" in RULES["CKV_AWS_145"].impact[1]
    assert "unencrypted" not in RULES["CKV_AWS_145"].impact[1].lower()
    assert "other monitoring is not evaluated" in RULES["CKV2_AWS_62"].impact[1]
    assert RULES["CKV2_AWS_61"].impact[0] == 0
    assert "other backups and recovery controls are not evaluated" in RULES["CKV_AWS_144"].impact[1]


def test_impact_explanations_preserve_distinct_rule_ratings():
    r = assess_resource("aws_s3_bucket.example", TEST_TF_RULES)
    impact_rules = {item["rule_id"]: item for item in r.factors["impact"].rule_details}

    assert impact_rules["CKV_AWS_18"]["value"] == 1
    assert impact_rules["CKV_AWS_21"]["value"] == 1
    assert impact_rules["CKV2_AWS_61"]["value"] == 0
    assert impact_rules["CKV_AWS_145"]["value"] == 2
    assert "CKV2_AWS_6" not in impact_rules
    assert len({impact_rules[rid]["reason"] for rid in (
        "CKV_AWS_18", "CKV_AWS_21", "CKV2_AWS_61", "CKV_AWS_145"
    )}) == 4
    assert all(item["reason"] and item["confidence"] for item in impact_rules.values())
    assert r.score == 88
    assert r.level == "CRITICAL"
    assert r.status == INCOMPLETE


def test_critical_threshold_starts_at_75():
    assert level_for(74) == "HIGH"
    assert level_for(75) == "CRITICAL"


def test_empty_rules_gives_no_score():
    r = assess_resource("b", [])
    assert r.score is None
    assert r.level is None


def test_internal_cap_requires_explicit_evidence(monkeypatch):
    import risk_engine

    monkeypatch.setitem(
        risk_engine.RULES,
        "TEST_HIGH_CONTEXT",
        RuleProfile("test rule", impact=(3, "High impact", "HIGH"),
                    exploitability=(3, "Easy to exploit", "HIGH")),
    )
    r = assess_resource("internal", ["TEST_HIGH_CONTEXT"], data_sensitivity=3,
                        internal_exposure_evidence="Approved private-network policy: policy-123")
    assert r.score == 65
    assert r.level == "MEDIUM"
    assert r.cap_applied is True
    assert r.factors["exposure"].value == 0
    assert r.factors["exposure"].evidence == "Approved private-network policy: policy-123"


def test_unknown_or_public_exposure_never_gets_internal_cap(monkeypatch):
    import risk_engine

    monkeypatch.setitem(
        risk_engine.RULES,
        "TEST_HIGH_CONTEXT",
        RuleProfile("test rule", impact=(3, "High impact", "HIGH"),
                    exploitability=(3, "Easy to exploit", "HIGH")),
    )
    unknown = assess_resource("unknown", ["TEST_HIGH_CONTEXT"], data_sensitivity=3)
    assert unknown.factors["exposure"].value is None
    assert unknown.cap_applied is False

    public = assess_resource("public", ["CKV_AWS_20", "TEST_HIGH_CONTEXT"],
                              data_sensitivity=3,
                              internal_exposure_evidence="Should not override public evidence")
    assert public.factors["exposure"].value == 3
    assert public.level == "CRITICAL"
    assert public.cap_applied is False
