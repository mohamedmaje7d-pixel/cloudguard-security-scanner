import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import scanner
from scanner import scan_content


TEST_TF_RULES = [
    "CKV_AWS_20", "CKV2_AWS_6", "CKV_AWS_18", "CKV_AWS_21",
    "CKV2_AWS_62", "CKV2_AWS_61", "CKV_AWS_144", "CKV_AWS_145",
]


def make_check(rule_id, resource):
    return {
        "check_id": rule_id,
        "check_name": f"Finding for {rule_id}",
        "file_path": "/input.tf",
        "file_line_range": [1, 2],
        "resource": resource,
        "guideline": "",
    }


def test_scan_input_uses_system_temp_and_is_removed_after_scan(monkeypatch):
    captured = {}

    def fake_run_checkov(file_path):
        scan_file = Path(file_path)
        scan_dir = scan_file.parent
        captured["scan_dir"] = scan_dir

        assert scan_dir.parent.resolve() == Path(tempfile.gettempdir()).resolve()
        assert scan_file.read_bytes() == b"resource {}"

        return [{"summary": {"passed": 0}, "results": {"failed_checks": []}}]

    monkeypatch.setattr(scanner, "run_checkov", fake_run_checkov)

    scan_content("test.tf", b"resource {}")

    assert not captured["scan_dir"].exists()


def test_checkov_subprocess_uses_scan_temp_for_intermediate_files(monkeypatch, tmp_path):
    scan_dir = tmp_path / "scan_test"
    scan_dir.mkdir()
    scan_file = scan_dir / "input.tf"
    scan_file.write_text("resource {}", encoding="utf-8")
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(stdout='{"results": []}', stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)

    assert scanner.run_checkov(str(scan_file)) == {"results": []}

    assert captured["command"] == [
        sys.executable, "-m", "checkov.main", "-f", str(scan_file),
        "-o", "json", "--quiet", "--compact"
    ]
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True
    assert captured["kwargs"]["timeout"] == scanner.SCAN_TIMEOUT
    env = captured["kwargs"]["env"]
    assert env["TMPDIR"] == str(scan_dir.resolve())
    assert env["TMP"] == str(scan_dir.resolve())
    assert env["TEMP"] == str(scan_dir.resolve())
    assert env["XDG_CACHE_HOME"] == str((scan_dir / "cache").resolve())


def test_scanner_groups_checkov_findings_and_calculates_contextual_risk(monkeypatch):
    raw = [{
        "summary": {"passed": 3},
        "results": {"failed_checks": [
            make_check(rule_id, "aws_s3_bucket.example") for rule_id in TEST_TF_RULES
        ]},
    }]
    monkeypatch.setattr("scanner.run_checkov", lambda _path: raw)

    result = scan_content("test.tf", b'resource "aws_s3_bucket" "example" {}')

    assert result["summary"]["by_severity"] == {"HIGH": 2, "MEDIUM": 3, "LOW": 3}
    assert result["summary"]["checkov_by_severity"] == {}
    assert result["summary"]["cloudguard_by_priority"] == {"HIGH": 2, "MEDIUM": 3, "LOW": 3}
    assert result["findings"][0]["severity"] == "HIGH"
    assert result["findings"][0]["checkov_severity"] is None
    assert result["findings"][0]["cloudguard_priority"] == "HIGH"
    assert result["findings"][0]["severity_source"] == "cloudguard_fallback"
    assert len(result["risk_assessments"]) == 1
    assessment = result["risk_assessments"][0]
    assert assessment["resource"] == "aws_s3_bucket.example"
    assert assessment["resource_scope"] == "resource"
    assert assessment["score"] == 88
    assert assessment["level"] == "CRITICAL"
    assert assessment["status"] == "INCOMPLETE"
    assert assessment["unknown_factors"] == ["data_sensitivity"]
    assert assessment["factors"]["data_sensitivity"]["value"] is None
    assert assessment["factors"]["data_sensitivity"]["evidence"] == "Data classification was not evaluated or was unavailable."
    assert assessment["factors"]["exposure"]["value"] == 3
    exposure = assessment["factors"]["exposure"]
    assert exposure["rating_source_rule"] == "CKV_AWS_20"
    exposure_roles = {item["rule_id"]: item["evidence_role"] for item in exposure["rule_details"]}
    assert exposure_roles["CKV_AWS_20"] == "direct"
    assert exposure_roles["CKV2_AWS_6"] == "supporting"
    assert all(item["finding_status"] == "FAILED" for item in exposure["rule_details"])
    assert assessment["factors"]["impact"]["rating_source_rule"] == "CKV_AWS_20"
    assert "CKV2_AWS_6" not in assessment["factors"]["impact"]["contributing_rules"]


def test_scanner_assesses_each_resource_separately(monkeypatch):
    raw = [{
        "summary": {"passed": 0},
        "results": {"failed_checks": [
            make_check("CKV_AWS_20", "bucket.public"),
            make_check("CKV_AWS_18", "bucket.other"),
        ]},
    }]
    monkeypatch.setattr("scanner.run_checkov", lambda _path: raw)

    result = scan_content("input.tf", b"resource {}")

    assessments = {item["resource"]: item for item in result["risk_assessments"]}
    assert set(assessments) == {"bucket.public", "bucket.other"}
    assert assessments["bucket.public"]["factors"]["exposure"]["value"] == 3
    assert assessments["bucket.other"]["factors"]["exposure"]["value"] is None
    assert all(item["resource_scope"] == "resource" for item in assessments.values())


def test_missing_resource_ids_are_labeled_file_level(monkeypatch):
    raw = [{
        "summary": {"passed": 0},
        "results": {"failed_checks": [
            make_check("CKV_AWS_20", ""),
            make_check("CKV_AWS_18", ""),
        ]},
    }]
    monkeypatch.setattr("scanner.run_checkov", lambda _path: raw)

    result = scan_content("input.tf", b"resource {}")

    assert len(result["risk_assessments"]) == 1
    assessment = result["risk_assessments"][0]
    assert assessment["resource_scope"] == "file"
    assert assessment["resource"] == "File-level assessment: input.tf"


def test_reported_checkov_severity_is_separate_from_internal_fallback(monkeypatch):
    check = make_check("CKV_AWS_20", "aws_s3_bucket.example")
    check["severity"] = "CRITICAL"
    raw = [{"summary": {"passed": 0}, "results": {"failed_checks": [check]}}]
    monkeypatch.setattr("scanner.run_checkov", lambda _path: raw)

    result = scan_content("input.tf", b"resource {}")
    finding = result["findings"][0]

    assert finding["checkov_severity"] == "CRITICAL"
    assert finding["cloudguard_priority"] is None
    assert finding["severity_source"] == "checkov"
    assert result["summary"]["checkov_by_severity"] == {"CRITICAL": 1}
    assert result["summary"]["cloudguard_by_priority"] == {}
