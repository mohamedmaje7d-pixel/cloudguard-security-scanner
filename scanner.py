import os
import json
import sys
import subprocess
import tempfile
import shutil
from dataclasses import asdict

from risk_engine import assess_resource

ALLOWED_EXTENSIONS = {".tf", ".json", ".yaml", ".yml", "Dockerfile"}
SCAN_TIMEOUT = 60  # ثانية

# خطورة تقديرية للقواعد الشائعة، تُستخدم لما Checkov لا يرجع خطورة (من غير API key)
SEVERITY_MAP = {
    "CKV_AWS_20": "HIGH",      # ACL يسمح بقراءة عامة
    "CKV_AWS_57": "CRITICAL",  # ACL يسمح بكتابة عامة
    "CKV2_AWS_6": "HIGH",      # غياب Public Access Block
    "CKV_AWS_19": "HIGH",      # تشفير البيانات أثناء التخزين
    "CKV_AWS_93": "MEDIUM",    # سياسة الـ bucket قد تقفل الوصول
    "CKV_AWS_18": "MEDIUM",    # تفعيل access logging
    "CKV_AWS_21": "MEDIUM",    # تفعيل versioning
    "CKV_AWS_145": "MEDIUM",   # تشفير KMS افتراضي
    "CKV2_AWS_62": "LOW",      # event notifications
    "CKV2_AWS_61": "LOW",      # lifecycle configuration
    "CKV_AWS_144": "LOW",      # cross-region replication
}


def detect_framework(filename: str, content: str) -> str:
    """تحديد نوع الملف تقريبًا حسب الامتداد أو المحتوى."""
    lower = filename.lower()

    if lower.endswith(".tf"):
        return "terraform"

    if lower.endswith("dockerfile") or content.lstrip().upper().startswith("FROM "):
        return "dockerfile"

    if lower.endswith((".yaml", ".yml")):
        if "apiVersion:" in content and "kind:" in content:
            return "kubernetes"
        return "cloudformation"

    if lower.endswith(".json"):
        return "cloudformation"

    return "unknown"


def run_checkov(file_path: str) -> dict:
    """Run Checkov through the current Python interpreter."""
    # Keep Checkov's temp files and cache files inside this scan's writable
    # system-temp directory (for example, /tmp on Vercel).
    scratch_dir = os.path.dirname(os.path.abspath(file_path))
    checkov_env = os.environ.copy()
    checkov_env.update({
        "TMPDIR": scratch_dir,
        "TMP": scratch_dir,
        "TEMP": scratch_dir,
        "XDG_CACHE_HOME": os.path.join(scratch_dir, "cache"),
    })

    result = subprocess.run(
        [
            sys.executable,
            "-m", "checkov.main",
            "-f", file_path,
            "-o", "json",
            "--quiet",
            "--compact"
        ],
        capture_output=True,
        text=True,
        timeout=SCAN_TIMEOUT,
        env=checkov_env,
    )

    # Checkov قد يرجع كود خروج 1 عند وجود مشاكل، وهذا طبيعي
    output = result.stdout.strip()

    if not output:
        raise RuntimeError(
            f"Checkov لم يُرجع نتائج. التفاصيل: {result.stderr}"
        )

    try:
        return json.loads(output)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"تعذر قراءة نتائج Checkov بصيغة JSON: {e}\n"
            f"{output[:1000]}"
        )


def normalize_results(raw) -> dict:
    """تحويل نتائج Checkov لصيغة موحدة وسهلة للعرض."""
    if isinstance(raw, dict):
        raw = [raw]

    findings = []
    passed = 0
    checkov_by_severity = {}
    cloudguard_by_priority = {}

    for block in raw:
        passed += block.get("summary", {}).get("passed", 0)

        for check in block.get("results", {}).get("failed_checks", []):
            line_range = check.get("file_line_range", [0, 0])
            check_id = check.get("check_id", "")
            original_severity = (check.get("severity") or "").upper() or None
            fallback_priority = SEVERITY_MAP.get(check_id)
            resolved_priority = original_severity or fallback_priority or "UNKNOWN"

            if original_severity:
                checkov_by_severity[original_severity] = (
                    checkov_by_severity.get(original_severity, 0) + 1
                )
            else:
                priority = fallback_priority or "UNKNOWN"
                cloudguard_by_priority[priority] = cloudguard_by_priority.get(priority, 0) + 1

            findings.append({
                "rule_id": check_id,
                "title": check.get("check_name", ""),
                # Keep the legacy resolved value for sorting/filter compatibility,
                # while exposing the original source and fallback separately.
                "severity": resolved_priority,
                "checkov_severity": original_severity,
                "cloudguard_priority": (
                    (fallback_priority or "UNKNOWN") if not original_severity else None
                ),
                "severity_source": (
                    "checkov" if original_severity else
                    "cloudguard_fallback" if fallback_priority else "unknown"
                ),
                "file": check.get("file_path", "").lstrip("/"),
                "line": line_range[0],
                "resource": check.get("resource", ""),
                "guideline": check.get("guideline", ""),
            })

    severity_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "UNKNOWN": 4
    }

    findings.sort(
        key=lambda f: severity_order.get(f["severity"], 4)
    )

    summary = {
        "total_failed": len(findings),
        "total_passed": passed,
        "by_severity": {},
        "checkov_by_severity": checkov_by_severity,
        "cloudguard_by_priority": cloudguard_by_priority,
    }

    for finding in findings:
        severity = finding["severity"]
        summary["by_severity"][severity] = (
            summary["by_severity"].get(severity, 0) + 1
        )

    return {
        "summary": summary,
        "findings": findings
    }


def scan_content(filename: str, content: bytes) -> dict:
    """الدالة الرئيسية: تستقبل الملف وتعيد النتائج وتحذف الملف المؤقت دائمًا."""
    text = content.decode("utf-8", errors="replace")
    framework = detect_framework(filename, text)

    # Use the system temp directory so this works in read-only deployments.
    tmp_dir = tempfile.mkdtemp(prefix="scan_")

    try:
        safe_name = "input" + os.path.splitext(filename)[1]

        if filename.lower().endswith("dockerfile"):
            safe_name = "Dockerfile"

        file_path = os.path.join(tmp_dir, safe_name)

        with open(file_path, "wb") as f:
            f.write(content)

        raw = run_checkov(file_path)
        result = normalize_results(raw)
        result["framework"] = framework

        # Checkov findings retain their own severity. CloudGuard assessments
        # are calculated independently for each resource from its rule IDs.
        assessment_groups = {}
        for finding in result["findings"]:
            resource_id = str(finding.get("resource") or "").strip()
            if resource_id:
                group_key = ("resource", resource_id)
                display_name = resource_id
                resource_scope = "resource"
            else:
                file_name = finding.get("file") or filename
                group_key = ("file", file_name)
                display_name = f"File-level assessment: {file_name}"
                resource_scope = "file"
            group = assessment_groups.setdefault(group_key, {
                "resource": display_name,
                "resource_scope": resource_scope,
                "rule_ids": [],
            })
            group["rule_ids"].append(finding["rule_id"])

        result["risk_assessments"] = [
            asdict(assess_resource(
                group["resource"],
                group["rule_ids"],
                resource_scope=group["resource_scope"],
            ))
            for group in assessment_groups.values()
        ]

        return result

    finally:
        # حذف الملف والمجلد المؤقت دائمًا
        shutil.rmtree(tmp_dir, ignore_errors=True)
