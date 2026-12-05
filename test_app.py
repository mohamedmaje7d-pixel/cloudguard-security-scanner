from fastapi.testclient import TestClient
from pathlib import Path

import scanner
from app import app
from test_scanner_risk_integration import TEST_TF_RULES, make_check


def test_scan_api_returns_separate_checkov_and_cloudguard_results(monkeypatch):
    raw = [{
        "summary": {"passed": 2},
        "results": {"failed_checks": [
            make_check(rule_id, "aws_s3_bucket.example") for rule_id in TEST_TF_RULES
        ]},
    }]
    monkeypatch.setattr(scanner, "run_checkov", lambda _path: raw)

    response = TestClient(app).post(
        "/scan",
        files={"file": ("test.tf", b'resource "aws_s3_bucket" "example" {}', "text/plain")},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["by_severity"] == {"HIGH": 2, "MEDIUM": 3, "LOW": 3}
    assert data["findings"][0]["severity"] == "HIGH"
    assessment = data["risk_assessments"][0]
    assert assessment["score"] == 88
    assert assessment["level"] == "CRITICAL"
    assert assessment["status"] == "INCOMPLETE"
    assert assessment["factors"]["data_sensitivity"]["value"] is None
    assert "data_sensitivity" in assessment["unknown_factors"]
    assert assessment["factors"]["exposure"]["evidence"]
    assert assessment["factors"]["exposure"]["confidence"] == "HIGH"
    exposure = assessment["factors"]["exposure"]
    assert exposure["effective_state"] == "NOT_EVALUATED"
    assert exposure["confidence"] == "HIGH"
    assert "effective_state" in exposure and "confidence" in exposure
    assert assessment["factors"]["exploitability"]["confidence"] == "HIGH"


def test_scan_api_preserves_upload_validation():
    client = TestClient(app)
    unsupported = client.post("/scan", files={"file": ("notes.txt", b"text", "text/plain")})
    empty = client.post("/scan", files={"file": ("empty.tf", b"", "text/plain")})
    oversized = client.post(
        "/scan", files={"file": ("large.tf", b"x" * (1024 * 1024 + 1), "text/plain")}
    )

    assert unsupported.status_code == 400
    assert empty.status_code == 400
    assert oversized.status_code == 413


def test_dashboard_labels_checkov_reported_severity_explicitly():
    dashboard = Path("templates/index.html").read_text(encoding="utf-8")

    assert "Checkov-reported Critical + High findings" in dashboard
    assert "Severity comes from Checkov. Priority is a CloudGuard fallback when Checkov does not report severity." in dashboard
    assert "Evidence confidence" in dashboard
    assert "does not verify live AWS access" in dashboard
    assert "Effective AWS accessibility:" in dashboard
    assert "Potential configuration exposure from scanned IaC" in dashboard
    assert "Rule-based estimate conditional on the configuration being effective" in dashboard
    assert 'factor.effective_state || "NOT_EVALUATED"' in dashboard


def test_new_scan_dashboard_preserves_real_upload_and_scan_controls():
    dashboard = Path("templates/index.html").read_text(encoding="utf-8")

    assert "New Security Scan" in dashboard
    assert "Scan a file" in dashboard
    assert "Choose file" in dashboard
    assert "Drag &amp; drop" in dashboard
    assert 'accept=".tf,.json,.yaml,.yml,Dockerfile"' in dashboard
    assert 'const MAX_SIZE = 1024 * 1024;' in dashboard
    assert "Supported: .tf, .json, .yaml, .yml, Dockerfile &#183; Max 1 MB" in dashboard
    assert "Checkov defaults" in dashboard
    assert "No additional scan options are configured in this app." in dashboard
    assert 'fd.append("file", selectedFile)' in dashboard
    assert 'xhr.open("POST", "/scan")' in dashboard
    assert 'id="scan-btn" type="button" disabled' in dashboard
    assert 'role="alert" aria-live="assertive"' in dashboard
    assert 'role="status" aria-live="polite"' in dashboard
    assert "This file is empty." in dashboard
    assert "File is larger than 1 MB. Reduce its size and try again." in dashboard
    assert "Cannot reach the server. Check that the service is running." in dashboard
    assert "Scan took too long. Try a smaller file." in dashboard
    assert "Scan failed. Try again." in dashboard
    assert r"Analyzing with Checkov\u2026" in dashboard
    assert 'id="data-sensitivity-action"' in dashboard
    assert 'sensitivity.value === null || sensitivity.value === undefined' in dashboard


def test_findings_table_has_expandable_details_and_mobile_layout():
    dashboard = Path("templates/index.html").read_text(encoding="utf-8")

    assert 'class: "table-details-toggle"' in dashboard
    assert 'class: "technical-details", open: ""' in dashboard
    assert '"aria-expanded": String(expanded)' in dashboard
    assert '"data-label": "Severity"' in dashboard
    assert '"aria-label": `View details for ${f.rule_id || "unknown rule"}`' in dashboard
    assert '"data-label": "Line", class: "line-cell", text: `Line ${lineNumber}`' in dashboard
    assert '"data-label": "Status", class: "status-cell", text: "Failed"' in dashboard
    assert '"data-label": "CloudGuard priority"' in dashboard
    assert 'text: "View"' in dashboard
    assert 'text: "Recommendation"' in dashboard
    assert 'filter !== "ALL" && fallbackPriority !== filter' in dashboard
    assert '"colspan": "6"' in dashboard
    assert 'Severity comes from Checkov. Priority is a CloudGuard fallback when Checkov does not report severity.' in dashboard
    assert 'File contents are not displayed or stored. Finding details show only the security rule, evidence, and recommendation.' in dashboard
    assert "@media (max-width:640px)" in dashboard
    assert "#findings-panel .findings-table tbody tr.row { display:grid;grid-template-columns:repeat(6,minmax(0,1fr))" in dashboard
    assert 'td[data-label="Line"] { grid-column:1/3;grid-row:3' in dashboard
    assert 'LOW: "var(--color-low)", PASSED: "var(--success)"' in dashboard
    assert ".sev-LOW { color: var(--color-low); border-color: var(--low-border); background: var(--low-surface); }" in dashboard
    assert ".sev-PASSED { color: var(--success-text); border-color: var(--success-border); background: var(--success-surface); }" in dashboard
    assert '$("search").addEventListener("input", renderTable)' in dashboard
    assert '$("sort").addEventListener("change", renderTable)' in dashboard


def test_results_dashboard_has_resource_overview_and_progressive_evidence():
    dashboard = Path("templates/index.html").read_text(encoding="utf-8")

    assert '<th scope="col">Severity</th><th scope="col">CloudGuard priority</th><th scope="col">Rule</th><th scope="col">Line</th><th scope="col">Status</th><th scope="col">Details</th>' in dashboard
    assert "Checkov findings with CloudGuard fallback metadata" not in dashboard
    assert 'class: "resource-score"' in dashboard
    assert 'class: "assessment-status status-${assessment.status || "UNKNOWN"}"' in dashboard
    assert 'class: "factor-disclosure"' in dashboard
    assert 'text: "Evidence and rationale"' in dashboard
    assert 'text: "Why this score?"' in dashboard
    assert "Data classification is not currently evaluated by this scanner." in dashboard
    assert 'factor.effective_state || "NOT_EVALUATED"' in dashboard
    assert 'class: "key-finding"' in dashboard
    assert 'Potential configuration exposure from scanned IaC' in dashboard
    assert 'Rule-based estimate conditional on the configuration being effective' in dashboard


def test_dashboard_uses_one_semantic_color_system():
    dashboard = Path("templates/index.html").read_text(encoding="utf-8")

    assert dashboard.count(":root {") == 1
    for token in (
        "--color-bg: #080E1B",
        "--color-sidebar: #0B1426",
        "--color-section: #111D32",
        "--color-card: #17263D",
        "--color-elevated: #20334F",
        "--color-input: #14223A",
        "--color-border: #2B405E",
        "--color-primary: #1677FF",
        "--color-cyan: #38BDF8",
        "--color-text-secondary: #A3B2C7",
        "--color-critical: #F43F5E",
        "--color-high: #F97316",
        "--color-medium: #F59E0B",
        "--color-low: #38BDF8",
        "--color-success: #10B981",
        "--color-unknown: #94A3B8",
        "--focus-ring-width: 2px",
    ):
        assert token in dashboard
    assert ".sev-LOW { color: var(--color-low);" in dashboard
    assert ".sev-PASSED { color: var(--color-success);" in dashboard
    assert ".panel { min-width:0;padding:22px;border:1px solid var(--color-border);border-radius:var(--radius-lg);background:var(--color-section);" in dashboard
    assert ".kpi { padding:17px 19px;background:var(--color-card); }" in dashboard
    assert ".factor { background:var(--color-card);border-color:var(--color-border); }" in dashboard
    assert "th { background:var(--color-elevated);color:var(--color-text-secondary); }" in dashboard
    assert "tbody tr.row { background:var(--color-card); }" in dashboard
    assert ".technical-details { padding:10px 12px;border:1px solid var(--color-border);border-radius:var(--radius-md);background:var(--color-elevated); }" in dashboard
    assert ".nav-link.active,.nav-link.active:hover" in dashboard
    assert ".btn:active:not(:disabled)" in dashboard
    assert ".btn-secondary:hover:not(:disabled)" in dashboard
    assert ".level-CRITICAL { color:var(--color-critical);" in dashboard
