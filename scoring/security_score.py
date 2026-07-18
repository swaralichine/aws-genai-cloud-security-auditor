"""Calculate an IAM-scope posture score with explicit coverage context."""

from __future__ import annotations

from typing import Any

WEIGHTS = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 4, "LOW": 1}


def calculate_security_score(findings: list[dict[str, Any]], coverage: dict[str, Any] | None = None) -> dict[str, Any]:
    counts = {severity: 0 for severity in WEIGHTS}
    for item in findings:
        severity = str(item.get("finding", {}).get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1

    deduction = min(100, sum(counts[level] * WEIGHTS[level] for level in WEIGHTS))
    score = 100 - deduction
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    risk_level = "LOW" if score >= 90 else "MODERATE" if score >= 70 else "HIGH" if score >= 40 else "CRITICAL"
    return {
        "score": score,
        "grade": grade,
        "risk_level": risk_level,
        "counts": counts,
        "deduction": deduction,
        "scope_label": "IAM configuration score",
        "coverage_complete": bool((coverage or {}).get("scan_errors", 0) == 0),
        "disclaimer": "This score reflects only the IAM identities and policies successfully evaluated in this run; it is not an overall AWS account security score.",
    }
