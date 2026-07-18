"""Streamlit dashboard for the IAM-focused audit report."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import streamlit as st

from config import JSON_REPORT_PATH, PDF_REPORT_PATH

st.set_page_config(page_title="AWS GenAI IAM Security Auditor", page_icon="🔐", layout="wide")


def _load_report() -> dict[str, Any]:
    try:
        return json.loads(JSON_REPORT_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        st.error("No audit report exists yet.")
        st.code("python auditor.py --skip-ai", language="bash")
        st.stop()
    except json.JSONDecodeError as error:
        st.error(f"security_report.json is invalid: {error}")
        st.stop()


def _policy_names(identity: dict[str, Any]) -> str:
    return ", ".join(policy.get("name", "Unknown") for policy in identity.get("effective_policies", [])) or "None"


st.title("🔐 AWS GenAI IAM Security Auditor")
st.caption("Identity inventory • permission-policy checks • role trust analysis • Bedrock-assisted remediation")

report = _load_report()
metadata = report.get("metadata", {})
score = report.get("security_score", {})
summary = report.get("summary", {})
coverage = report.get("coverage", {})
identities = report.get("identities", [])
scan_log = report.get("scan_log", [])
findings = report.get("findings", [])

with st.sidebar:
    st.header("Report")
    st.write(f"Generated: {metadata.get('generated_at', 'Unknown')}")
    if st.button("Refresh dashboard", use_container_width=True):
        st.rerun()
    if PDF_REPORT_PATH.exists():
        st.download_button("Download final PDF", PDF_REPORT_PATH.read_bytes(), PDF_REPORT_PATH.name, "application/pdf", use_container_width=True)
    st.divider()
    st.caption("Run a complete deterministic IAM audit:")
    st.code("python auditor.py --skip-ai", language="bash")

if coverage.get("limited_by_max_identities"):
    st.warning(
        f"Limited test run: {coverage.get('identities_selected', 0)} of {coverage.get('identities_discovered', 0)} discovered identities were selected. "
        "Do not interpret the score as account-wide IAM coverage."
    )
else:
    st.info(metadata.get("scan_scope", "IAM-focused audit"))

st.caption(score.get("disclaimer", "This is an IAM-scope score."))

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("IAM score", f"{score.get('score', 0)}/100")
m2.metric("Risk", score.get("risk_level", "Unknown"))
m3.metric("Identities scanned", coverage.get("identities_selected", len(identities)))
m4.metric("Policies scanned", f"{coverage.get('policies_scanned', 0)}/{coverage.get('policies_discovered', 0)}")
m5.metric("Findings", summary.get("total_findings", len(findings)))

if coverage.get("scan_errors", 0):
    st.error(f"{coverage['scan_errors']} policy or collection operations failed. Review the Scan Details tab before trusting the score.")

overview_tab, identities_tab, findings_tab, scan_tab, report_tab = st.tabs([
    "Overview", "Identities & Policies", "Findings", "Scan Details", "PDF Report"
])

with overview_tab:
    st.subheader("Severity breakdown")
    severity_df = pd.DataFrame({
        "Severity": ["Critical", "High", "Medium", "Low"],
        "Count": [summary.get("critical", 0), summary.get("high", 0), summary.get("medium", 0), summary.get("low", 0)],
    }).set_index("Severity")
    st.bar_chart(severity_df)

    st.subheader("Coverage")
    coverage_df = pd.DataFrame([
        ["Identities discovered", coverage.get("identities_discovered", 0)],
        ["Identities selected", coverage.get("identities_selected", 0)],
        ["Users scanned", coverage.get("users_scanned", 0)],
        ["Roles scanned", coverage.get("roles_scanned", 0)],
        ["Permission policies scanned", coverage.get("policies_scanned", 0)],
        ["Permission statements evaluated", coverage.get("policy_statements_evaluated", 0)],
        ["Role trust policies scanned", coverage.get("trust_policies_scanned", 0)],
        ["Scan errors", coverage.get("scan_errors", 0)],
    ], columns=["Metric", "Value"])
    st.dataframe(coverage_df, use_container_width=True, hide_index=True)

    if not findings:
        st.success("No supported high-risk IAM patterns were detected in the successfully evaluated policies.")
        st.warning("This is not proof of complete least privilege. Review passed policies and scan limitations below.")

with identities_tab:
    st.subheader("IAM identity inventory")
    identity_rows = []
    for identity in identities:
        identity_rows.append({
            "Type": identity.get("type"), "Name": identity.get("name"), "ARN": identity.get("arn"),
            "Direct managed": len(identity.get("managed_policies", [])),
            "Inline": len(identity.get("inline_policies", [])), "Groups": len(identity.get("groups", [])),
            "Effective policies": len(identity.get("effective_policies", [])),
        })
    st.dataframe(pd.DataFrame(identity_rows), use_container_width=True, hide_index=True)

    for identity in identities:
        with st.expander(f"{identity.get('type')} — {identity.get('name')}"):
            st.write(f"**ARN:** {identity.get('arn', 'Unknown')}")
            groups = identity.get("groups", [])
            st.write("**Groups:** " + (", ".join(group.get("name", "Unknown") for group in groups) if groups else "None"))
            st.write("**Effective policy names:**")
            for policy in identity.get("effective_policies", []):
                source = policy.get("source", "unknown")
                inherited = f" via group {policy.get('group')}" if policy.get("group") else ""
                st.write(f"- `{policy.get('name')}` — {source}{inherited}")

with findings_tab:
    st.subheader("Security findings")
    if not findings:
        st.info("No findings to display for this run.")
    severity_options = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    selected = st.multiselect("Severity", severity_options, default=severity_options)
    query = st.text_input("Search findings")
    for item in findings:
        finding = item.get("finding", {})
        identity = item.get("identity", {})
        policy = item.get("policy", {})
        if finding.get("severity") not in selected:
            continue
        haystack = json.dumps(item).lower()
        if query and query.lower() not in haystack:
            continue
        with st.expander(f"{finding.get('severity')} • {finding.get('control_id')} • {finding.get('issue')}"):
            c1, c2 = st.columns(2)
            c1.write(f"**Identity:** {identity.get('type')} {identity.get('name')}")
            c2.write(f"**Policy:** {policy.get('name')} ({policy.get('source')})")
            st.write(f"**Category:** {finding.get('category')}")
            st.write(f"**Description:** {finding.get('description')}")
            st.write("**Evidence:**")
            st.json(finding.get("evidence", {}))
            st.write(f"**Recommendation:** {finding.get('recommendation')}")
            analysis = item.get("ai_analysis", {})
            st.markdown("#### Bedrock analysis")
            st.write(analysis.get("risk_summary", "Not available"))
            for label, key in [("Attack scenarios", "attack_scenarios"), ("Business impact", "business_impact"), ("Remediation steps", "remediation_steps")]:
                values = analysis.get(key, [])
                if values:
                    st.markdown(f"**{label}**")
                    for value in values:
                        st.write(f"- {value}")

with scan_tab:
    st.subheader("Every policy evaluated")
    log_rows = []
    for item in scan_log:
        log_rows.append({
            "Identity": f"{item.get('identity_type')} {item.get('identity_name')}",
            "Policy": item.get("policy_name"), "Source": item.get("policy_source"),
            "Statements": item.get("statement_count", 0), "Status": item.get("status"),
            "Findings": item.get("finding_count", 0), "Error": item.get("error") or "",
        })
    st.dataframe(pd.DataFrame(log_rows), use_container_width=True, hide_index=True)

    passed = [item for item in scan_log if item.get("status") == "PASS"]
    if passed:
        st.subheader("Passed evaluations")
        st.caption("PASS means no currently supported high-risk pattern matched; it is not a formal certification of least privilege.")
        for item in passed:
            with st.expander(f"PASS • {item.get('identity_name')} • {item.get('policy_name')}"):
                st.write(f"Statements evaluated: {item.get('statement_count', 0)}")
                review_checks = [check for check in item.get("checks", []) if check.get("status") == "REVIEW"]
                if review_checks:
                    st.write("Review notes:")
                    st.json(review_checks)
                else:
                    st.write("No review notes were generated.")

with report_tab:
    st.subheader("Final PDF report")
    if PDF_REPORT_PATH.exists():
        st.success(f"PDF ready: {PDF_REPORT_PATH.name}")
        st.download_button("Download PDF report", PDF_REPORT_PATH.read_bytes(), PDF_REPORT_PATH.name, "application/pdf")
    else:
        st.warning("PDF not found. Run the auditor again.")
    st.subheader("Known limitations")
    st.write(metadata.get("limitations", "Not provided"))
