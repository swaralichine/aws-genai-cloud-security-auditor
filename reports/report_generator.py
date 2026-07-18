"""Generate structured JSON and a human-readable IAM audit PDF."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config import JSON_REPORT_PATH, PDF_REPORT_PATH


def _text(value: Any, default: str = "Not available") -> str:
    if value is None or value == "":
        return default
    return escape(str(value))


def _footer(canvas: Any, document: Any) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#6B7280"))
    canvas.drawString(0.55 * inch, 0.35 * inch, "AWS GenAI IAM Security Auditor")
    canvas.drawRightString(7.95 * inch, 0.35 * inch, f"Page {document.page}")
    canvas.restoreState()


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "Title": ParagraphStyle("AuditTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=colors.HexColor("#172B4D"), alignment=TA_CENTER, spaceAfter=12),
        "Subtitle": ParagraphStyle("Subtitle", parent=base["BodyText"], fontSize=9.5, leading=13, textColor=colors.HexColor("#374151"), alignment=TA_CENTER, spaceAfter=16),
        "H2": ParagraphStyle("H2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=14, leading=17, textColor=colors.HexColor("#172B4D"), spaceBefore=14, spaceAfter=7),
        "H3": ParagraphStyle("H3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5, leading=13, textColor=colors.HexColor("#172B4D"), spaceBefore=8, spaceAfter=4),
        "Body": ParagraphStyle("Body", parent=base["BodyText"], fontSize=8.7, leading=12, textColor=colors.HexColor("#273444")),
        "Small": ParagraphStyle("Small", parent=base["BodyText"], fontSize=7.5, leading=10, textColor=colors.HexColor("#374151")),
        "Label": ParagraphStyle("Label", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=colors.HexColor("#172B4D")),
        "Note": ParagraphStyle("Note", parent=base["BodyText"], fontSize=8, leading=11, textColor=colors.HexColor("#7C2D12"), backColor=colors.HexColor("#FFF7ED"), borderColor=colors.HexColor("#FDBA74"), borderWidth=0.5, borderPadding=7, spaceBefore=6, spaceAfter=8),
    }


def _styled_table(data: list[list[Any]], widths: list[float], header: bool = True, font_size: float = 7.5) -> Table:
    table = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D1D5DB")),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]
    if header:
        commands += [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172B4D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ]
    table.setStyle(TableStyle(commands))
    return table


def _build_pdf(report: dict[str, Any]) -> None:
    styles = _styles()
    metadata = report["metadata"]
    summary = report["summary"]
    score = report["security_score"]
    coverage = report["coverage"]
    identities = report["identities"]
    findings = report["findings"]
    scan_log = report["scan_log"]

    document = SimpleDocTemplate(
        str(PDF_REPORT_PATH), pagesize=letter,
        rightMargin=0.55 * inch, leftMargin=0.55 * inch,
        topMargin=0.5 * inch, bottomMargin=0.55 * inch,
        title="AWS GenAI IAM Security Audit Report",
    )
    story: list[Any] = [
        Paragraph("AWS GenAI IAM Security Audit Report", styles["Title"]),
        Paragraph("IAM identity inventory, permission-policy analysis, role trust review, and Bedrock-assisted remediation", styles["Subtitle"]),
    ]

    overview = [
        ["IAM Score", "Grade", "Identities", "Policies", "Findings"],
        [f"{score['score']}/100", score["grade"], str(summary["total_identities"]), str(coverage["policies_scanned"]), str(summary["total_findings"])],
    ]
    story.append(_styled_table(overview, [1.36 * inch] * 5, font_size=9))
    story.append(Paragraph(score["disclaimer"], styles["Note"]))

    story.append(Paragraph("Executive Summary", styles["H2"]))
    status = "No supported IAM risks were detected" if not findings else f"{len(findings)} IAM risk findings were detected"
    story.append(Paragraph(
        f"{_text(status)}. The audit successfully evaluated {_text(coverage['policies_scanned'])} of {_text(coverage['policies_discovered'])} discovered effective permission policies and {_text(coverage['trust_policies_scanned'])} role trust policies.",
        styles["Body"],
    ))

    story.append(Paragraph("Scan Coverage", styles["H2"]))
    coverage_rows = [
        ["Metric", "Value"],
        ["Identities discovered / selected", f"{coverage['identities_discovered']} / {coverage['identities_selected']}"],
        ["Users / roles scanned", f"{coverage['users_scanned']} / {coverage['roles_scanned']}"],
        ["Permission policies scanned", f"{coverage['policies_scanned']} / {coverage['policies_discovered']}"],
        ["Policies passed / with findings", f"{coverage['policies_passed']} / {coverage['policies_with_findings']}"],
        ["Permission statements evaluated", str(coverage['policy_statements_evaluated'])],
        ["Trust policies / statements evaluated", f"{coverage['trust_policies_scanned']} / {coverage['trust_statements_evaluated']}"],
        ["Collection or scan errors", str(coverage['scan_errors'])],
        ["Bedrock analysis", "Enabled" if coverage['ai_enabled'] else "Skipped"],
    ]
    story.append(_styled_table(coverage_rows, [3.2 * inch, 3.6 * inch]))
    if coverage.get("limited_by_max_identities"):
        story.append(Paragraph("This was a limited test run because --max-identities was used. The score does not represent all discovered IAM identities.", styles["Note"]))

    story.append(Paragraph("Severity Summary", styles["H2"]))
    counts = score["counts"]
    story.append(_styled_table(
        [["Critical", "High", "Medium", "Low"], [str(counts["CRITICAL"]), str(counts["HIGH"]), str(counts["MEDIUM"]), str(counts["LOW"])]],
        [1.7 * inch] * 4, font_size=9,
    ))

    story.append(Paragraph("IAM Identity Inventory", styles["H2"]))
    identity_rows: list[list[Any]] = [["Type", "Identity", "Direct managed", "Inline", "Groups", "Effective"]]
    for identity in identities:
        identity_rows.append([
            _text(identity.get("type")), Paragraph(_text(identity.get("name")), styles["Small"]),
            str(len(identity.get("managed_policies", []))), str(len(identity.get("inline_policies", []))),
            str(len(identity.get("groups", []))), str(len(identity.get("effective_policies", []))),
        ])
    if len(identity_rows) == 1:
        identity_rows.append(["-", "No identities discovered", "0", "0", "0", "0"])
    story.append(_styled_table(identity_rows, [0.55*inch, 2.7*inch, 0.95*inch, 0.65*inch, 0.6*inch, 0.75*inch]))

    story.append(PageBreak())
    story.append(Paragraph("Policy Evaluation Results", styles["H2"]))
    policy_rows: list[list[Any]] = [["Identity", "Policy", "Source", "Statements", "Status", "Findings"]]
    for item in scan_log:
        policy_rows.append([
            Paragraph(f"{_text(item.get('identity_type'))} {_text(item.get('identity_name'))}", styles["Small"]),
            Paragraph(_text(item.get("policy_name")), styles["Small"]),
            _text(item.get("policy_source")), str(item.get("statement_count", 0)),
            _text(item.get("status")), str(item.get("finding_count", 0)),
        ])
    if len(policy_rows) == 1:
        policy_rows.append(["-", "No policies evaluated", "-", "0", "-", "0"])
    story.append(_styled_table(policy_rows, [1.45*inch, 2.25*inch, 0.85*inch, 0.7*inch, 0.8*inch, 0.65*inch]))

    story.append(Paragraph("Detailed Security Findings", styles["H2"]))
    if not findings:
        story.append(Paragraph(
            "No supported deterministic IAM findings were detected. This means the evaluated policies did not match the auditor's high-risk patterns; it does not prove that every permission is least-privileged or that the broader AWS account is secure.",
            styles["Body"],
        ))

    for number, item in enumerate(findings, start=1):
        finding = item["finding"]
        identity = item["identity"]
        policy = item["policy"]
        analysis = item.get("ai_analysis", {})
        story.append(Paragraph(f"{number}. {_text(finding.get('severity'))} — {_text(finding.get('issue'))}", styles["H3"]))
        detail_rows = [
            [Paragraph("Control", styles["Label"]), Paragraph(_text(finding.get("control_id")), styles["Small"])],
            [Paragraph("Category", styles["Label"]), Paragraph(_text(finding.get("category")), styles["Small"])],
            [Paragraph("Identity", styles["Label"]), Paragraph(f"{_text(identity.get('type'))} {_text(identity.get('name'))}", styles["Small"])],
            [Paragraph("Policy", styles["Label"]), Paragraph(f"{_text(policy.get('name'))} ({_text(policy.get('source'))})", styles["Small"])],
            [Paragraph("Description", styles["Label"]), Paragraph(_text(finding.get("description")), styles["Small"])],
            [Paragraph("Evidence", styles["Label"]), Paragraph(_text(json.dumps(finding.get("evidence", {}), ensure_ascii=False)), styles["Small"])],
            [Paragraph("Recommendation", styles["Label"]), Paragraph(_text(finding.get("recommendation")), styles["Small"])],
            [Paragraph("AI risk summary", styles["Label"]), Paragraph(_text(analysis.get("risk_summary")), styles["Small"])],
        ]
        story.append(_styled_table(detail_rows, [1.25*inch, 5.55*inch], header=False))
        for label, key in [("Attack scenarios", "attack_scenarios"), ("Business impact", "business_impact"), ("Remediation steps", "remediation_steps")]:
            values = analysis.get(key) or []
            if values:
                story.append(Paragraph(label, styles["H3"]))
                for value in values if isinstance(values, list) else [values]:
                    story.append(Paragraph(f"• {_text(value)}", styles["Small"]))
        story.append(Spacer(1, 8))

    story.append(PageBreak())
    story.append(Paragraph("Scope and Limitations", styles["H2"]))
    story.append(Paragraph(_text(metadata["scan_scope"]), styles["Body"]))
    story.append(Paragraph(_text(metadata["limitations"]), styles["Note"]))
    story.append(Paragraph(f"Generated: {_text(metadata['generated_at'])}", styles["Small"]))

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)


def generate_report(
    findings: list[dict[str, Any]], security_score: dict[str, Any], identities: list[dict[str, Any]],
    coverage: dict[str, Any] | None = None, scan_log: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    coverage = coverage or {}
    scan_log = scan_log or []
    counts = security_score.get("counts", {})
    report = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool": "AWS GenAI IAM Security Auditor",
            "scan_scope": "IAM users and roles; direct, inline, and group-inherited permission policies; and IAM role trust policies.",
            "limitations": "This IAM-focused version does not evaluate root-user MFA, credential age, access-key usage, permission boundaries as a control, SCPs, resource-based policies outside IAM, or non-IAM services such as S3, EC2, VPC, KMS, CloudTrail, GuardDuty, RDS, and Lambda.",
        },
        "security_score": security_score,
        "summary": {
            "total_identities": len(identities), "total_findings": len(findings),
            "critical": counts.get("CRITICAL", 0), "high": counts.get("HIGH", 0),
            "medium": counts.get("MEDIUM", 0), "low": counts.get("LOW", 0),
        },
        "coverage": coverage,
        "identities": identities,
        "scan_log": scan_log,
        "findings": findings,
    }
    JSON_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    JSON_REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    _build_pdf(report)
    print(f"Dashboard data saved: {JSON_REPORT_PATH}")
    print(f"Final PDF report saved: {PDF_REPORT_PATH}")
    return report
