"""Run an IAM-focused security audit against the active AWS account."""

from __future__ import annotations

import argparse
from typing import Any

from aws.iam_client import get_policy_document
from aws.identity_client import get_all_identities
from aws.identity_mapper import map_identities_to_policies
from llm.security_analyzer import analyze_security_finding
from rag.retriever import retrieve_security_guidance
from reports.report_generator import generate_report
from scanners.iam_scanner import scan_iam_policy_detailed, scan_role_trust_policy_detailed
from scoring.security_score import calculate_security_score


def _fallback_analysis(finding: object) -> dict[str, Any]:
    return {
        "risk_summary": finding.description,
        "technical_explanation": "Bedrock analysis was skipped; the deterministic scanner result is shown.",
        "attack_scenarios": [],
        "business_impact": [],
        "remediation_steps": [finding.recommendation],
    }


def _finding_record(identity: dict[str, Any], policy: dict[str, Any], finding: object, ai_analysis: dict[str, Any]) -> dict[str, Any]:
    return {
        "identity": {"type": identity["type"], "name": identity["name"], "arn": identity["arn"]},
        "policy": {"name": policy["name"], "arn": policy.get("arn"), "source": policy["source"]},
        "finding": finding.to_dict(),
        "ai_analysis": ai_analysis,
    }


def run_security_audit(max_identities: int | None = None, skip_ai: bool = False) -> dict[str, Any]:
    print("\n================================")
    print("AWS GenAI IAM Security Auditor")
    print("================================")
    print("Discovering IAM users, roles, groups, permission policies, and role trust policies...")

    all_identities = map_identities_to_policies(get_all_identities())
    identities = all_identities[:max_identities] if max_identities is not None else all_identities

    coverage: dict[str, Any] = {
        "identities_discovered": len(all_identities),
        "identities_selected": len(identities),
        "users_scanned": sum(1 for item in identities if item["type"] == "USER"),
        "roles_scanned": sum(1 for item in identities if item["type"] == "ROLE"),
        "policies_discovered": sum(len(item.get("effective_policies", [])) for item in identities),
        "policies_scanned": 0,
        "policies_with_findings": 0,
        "policies_passed": 0,
        "policy_statements_evaluated": 0,
        "trust_policies_scanned": 0,
        "trust_statements_evaluated": 0,
        "scan_errors": 0,
        "limited_by_max_identities": max_identities is not None and len(all_identities) > len(identities),
        "ai_enabled": not skip_ai,
    }

    results: list[dict[str, Any]] = []
    scan_log: list[dict[str, Any]] = []
    managed_document_cache: dict[str, dict[str, Any]] = {}

    for index, identity in enumerate(identities, start=1):
        print(f"\n[{index}/{len(identities)}] {identity['type']} {identity['name']}")
        for policy in identity.get("effective_policies", []):
            log_entry = {
                "identity_type": identity["type"], "identity_name": identity["name"],
                "policy_name": policy["name"], "policy_source": policy["source"],
                "policy_arn": policy.get("arn"), "status": "ERROR", "finding_count": 0,
                "statement_count": 0, "checks": [], "error": None,
            }
            try:
                if policy["source"] in {"managed", "group_managed"}:
                    arn = policy["arn"]
                    if arn not in managed_document_cache:
                        managed_document_cache[arn] = get_policy_document(arn)
                    document = managed_document_cache[arn]
                else:
                    document = policy["document"]

                scan = scan_iam_policy_detailed(document, f"{identity['type']} {identity['name']} / {policy['name']}")
                findings = scan["findings"]
                coverage["policies_scanned"] += 1
                coverage["policy_statements_evaluated"] += scan["statement_count"]
                log_entry.update({
                    "status": "FINDINGS" if findings else "PASS",
                    "finding_count": len(findings),
                    "statement_count": scan["statement_count"],
                    "checks": scan["checks"],
                })
                if findings:
                    coverage["policies_with_findings"] += 1
                else:
                    coverage["policies_passed"] += 1

                for finding in findings:
                    print(f"  - {finding.severity}: {finding.issue}")
                    if skip_ai:
                        analysis = _fallback_analysis(finding)
                    else:
                        guidance = retrieve_security_guidance(finding)
                        analysis = analyze_security_finding(finding, guidance)
                    results.append(_finding_record(identity, policy, finding, analysis))
            except Exception as error:
                coverage["scan_errors"] += 1
                log_entry["error"] = f"{type(error).__name__}: {error}"
                print(f"  Warning: failed to scan policy {policy.get('name')}: {error}")
            scan_log.append(log_entry)

        if identity["type"] == "ROLE" and identity.get("trust_policy"):
            coverage["trust_policies_scanned"] += 1
            trust_policy = {"name": "AssumeRolePolicyDocument", "arn": None, "source": "trust"}
            trust_scan = scan_role_trust_policy_detailed(identity["trust_policy"], identity["name"])
            coverage["trust_statements_evaluated"] += trust_scan["statement_count"]
            scan_log.append({
                "identity_type": identity["type"], "identity_name": identity["name"],
                "policy_name": trust_policy["name"], "policy_source": "trust", "policy_arn": None,
                "status": "FINDINGS" if trust_scan["findings"] else "PASS",
                "finding_count": len(trust_scan["findings"]),
                "statement_count": trust_scan["statement_count"], "checks": trust_scan["checks"], "error": None,
            })
            for finding in trust_scan["findings"]:
                analysis = _fallback_analysis(finding) if skip_ai else analyze_security_finding(finding, retrieve_security_guidance(finding))
                results.append(_finding_record(identity, trust_policy, finding, analysis))

    score = calculate_security_score(results, coverage)
    report = generate_report(results, score, identities, coverage=coverage, scan_log=scan_log)
    print("\nAudit completed successfully!")
    print(f"Identities scanned: {coverage['identities_selected']}")
    print(f"Policies scanned: {coverage['policies_scanned']} / {coverage['policies_discovered']}")
    print(f"Total findings: {len(results)}")
    print(f"IAM configuration score: {score['score']}/100 ({score['grade']})")
    return report


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-identities", type=int, default=None, help="Scan only the first N identities for a test run.")
    parser.add_argument("--skip-ai", action="store_true", help="Run deterministic IAM checks without Bedrock calls.")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    run_security_audit(max_identities=args.max_identities, skip_ai=args.skip_ai)
