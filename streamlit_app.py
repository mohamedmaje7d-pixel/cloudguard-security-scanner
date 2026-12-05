import subprocess

import pandas as pd
import streamlit as st

from scanner import ALLOWED_EXTENSIONS, MAX_FILE_SIZE, scan_content


st.set_page_config(
    page_title="CloudGuard | فحص أمان البنية التحتية",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background: #080e1b; color: #f1f5f9; }
    [data-testid="stHeader"] { background: #080e1b; }
    .block-container { max-width: 1100px; padding-top: 2rem; }
    [data-testid="stMetric"] {
        background: #17263d; border: 1px solid #2b405e;
        padding: 1rem; border-radius: 10px;
    }
    div[data-testid="stFileUploader"] section {
        background: #111d32; border: 1px dashed #2b405e;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ CloudGuard")
st.caption("فحص أمان ملفات البنية التحتية وتقييم المخاطر")
st.success("الخدمة تعمل")

uploaded = st.file_uploader(
    "ارفع ملف البنية التحتية للفحص",
    type=["tf", "json", "yaml", "yml", "dockerfile"],
    help="الأنواع المدعومة: Terraform وJSON وYAML وDockerfile. الحد الأقصى 1 MB.",
)

if uploaded is not None:
    st.write(f"الملف المحدد: **{uploaded.name}**")
    if st.button("ابدأ الفحص", type="primary", use_container_width=True):
        content = uploaded.getvalue()
        if len(content) > MAX_FILE_SIZE:
            st.error("حجم الملف أكبر من 1 MB.")
        elif not content:
            st.error("الملف فارغ.")
        elif not any(uploaded.name.lower().endswith(ext.lower()) for ext in ALLOWED_EXTENSIONS):
            st.error("نوع الملف غير مدعوم.")
        else:
            try:
                with st.spinner("جارٍ فحص الملف..."):
                    st.session_state.scan_result = scan_content(uploaded.name, content)
                    st.session_state.scan_filename = uploaded.name
            except subprocess.TimeoutExpired:
                st.error("انتهت مهلة الفحص. حاول مرة أخرى بملف أصغر.")
            except Exception:
                st.error("حدث خطأ أثناء الفحص. راجع سجل التطبيق لمعرفة التفاصيل.")


result = st.session_state.get("scan_result")
if result:
    summary = result["summary"]
    st.divider()
    st.subheader(f"نتائج الفحص: {st.session_state.get('scan_filename', '')}")

    metrics = st.columns(4)
    metrics[0].metric("إجمالي المخالفات", summary["total_failed"])
    metrics[1].metric("الفحوصات الناجحة", summary["total_passed"])
    metrics[2].metric("الموارد المقيّمة", len(result.get("risk_assessments", [])))
    metrics[3].metric("الإطار", result.get("framework", "—"))

    by_severity = summary.get("by_severity", {})
    st.markdown("### المخالفات حسب الخطورة")
    severity_cols = st.columns(5)
    for col, severity in zip(severity_cols, ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")):
        col.metric(severity, by_severity.get(severity, 0))

    findings = result.get("findings", [])
    if findings:
        st.markdown("### تفاصيل النتائج")
        severities = sorted({item.get("severity", "UNKNOWN") for item in findings})
        selected = st.multiselect("تصفية حسب الخطورة", severities, default=severities)
        visible = [item for item in findings if item.get("severity", "UNKNOWN") in selected]
        st.dataframe(
            pd.DataFrame([
                {
                    "الخطورة": item.get("severity"),
                    "معرّف القاعدة": item.get("rule_id"),
                    "العنصر": item.get("resource") or "الملف",
                    "السطر": item.get("line"),
                    "الملف": item.get("file"),
                    "القاعدة": item.get("title"),
                }
                for item in visible
            ]),
            use_container_width=True,
            hide_index=True,
        )
        for item in visible:
            with st.expander(f"{item.get('rule_id')} — {item.get('title')}"):
                st.write(f"**المورد:** {item.get('resource') or 'تقييم على مستوى الملف'}")
                st.write(f"**الملف والسطر:** {item.get('file')} — {item.get('line')}")
                if item.get("guideline"):
                    st.write(f"**الإرشادات:** {item['guideline']}")
    else:
        st.info("لم يتم العثور على مخالفات في الفحوصات التي يدعمها Checkov.")

    assessments = result.get("risk_assessments", [])
    if assessments:
        st.markdown("### تقييم المخاطر السياقي")
        st.caption("هذا تقييم CloudGuard تقديري، وليس تصنيفًا رسميًا أو إثباتًا لوجود استغلال فعلي.")
        for assessment in assessments:
            score = assessment.get("score")
            score_label = f"{score}/100 · {assessment.get('level')}" if score is not None else "غير مكتمل"
            with st.expander(f"{assessment.get('resource')} — {score_label}"):
                factors = assessment.get("factors", {})
                rows = []
                for name, factor in factors.items():
                    rows.append({
                        "العامل": name,
                        "الدرجة": factor.get("value") if factor.get("value") is not None else "غير متاح",
                        "الثقة": factor.get("confidence"),
                        "السبب": factor.get("reason"),
                        "الدليل": factor.get("evidence"),
                    })
                if rows:
                    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

st.divider()
st.caption("CloudGuard — افحص ملفات Terraform وCloudFormation وKubernetes وDocker.")
