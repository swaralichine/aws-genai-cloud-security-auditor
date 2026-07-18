"""Deterministic IAM permission-policy and role trust-policy checks."""

from __future__ import annotations

from typing import Any

from models.findings import Finding

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
    "iam:addusertogroup",
    "iam:createaccesskey",
    "iam:updateloginprofile",
    "iam:createLoginProfile".lower(),
}

HIGH_IMPACT_WILDCARD_RESOURCE_ACTIONS = {
    "iam:passrole",
    "sts:assumerole",
    "kms:decrypt",
    "kms:encrypt",
    "kms:generatedatakey",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "lambda:updatefunctioncode",
    "lambda:updatefunctionconfiguration",
}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _strings(value: Any) -> list[str]:
    return [str(item) for item in _as_list(value)]


def _statement_id(statement: dict[str, Any], index: int) -> str:
    return str(statement.get("Sid") or f"Statement-{index}")


def _finding(
    *, severity: str, control_id: str, category: str, resource: str,
    issue: str, description: str, recommendation: str,
    statement_id: str, actions: list[str], resources: list[str],
) -> Finding:
    return Finding(
        severity=severity,
        service="IAM",
        resource=resource,
        issue=issue,
        description=description,
        recommendation=recommendation,
        control_id=control_id,
        category=category,
        evidence={
            "statement": statement_id,
            "actions": actions,
            "resources": resources,
        },
    )


def scan_iam_policy_detailed(
    policy_document: dict[str, Any], resource_name: str = "IAM Policy"
) -> dict[str, Any]:
    """Return findings plus transparent scan metrics for one permission policy."""
    findings: list[Finding] = []
    checks: list[dict[str, Any]] = []
    statements = _as_list(policy_document.get("Statement", []))
    allow_statements = 0

    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict):
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue

        allow_statements += 1
        sid = _statement_id(statement, index)
        actions = _strings(statement.get("Action"))
        not_actions = _strings(statement.get("NotAction"))
        resources = _strings(statement.get("Resource"))
        conditions = statement.get("Condition") or {}
        lower_actions = {action.lower() for action in actions}
        wildcard_resource = "*" in resources

        if "*" in actions and wildcard_resource:
            findings.append(_finding(
                severity="CRITICAL", control_id="IAM-001", category="Administrative access",
                resource=resource_name, issue="Unrestricted administrator permissions",
                description="An Allow statement grants every AWS action against every resource.",
                recommendation="Replace the statement with task-specific actions and resource ARNs, then add restrictive conditions.",
                statement_id=sid, actions=actions, resources=resources,
            ))
            checks.append({"control_id": "IAM-001", "statement": sid, "status": "FAIL"})
        elif "*" in actions:
            findings.append(_finding(
                severity="CRITICAL", control_id="IAM-002", category="Action scope",
                resource=resource_name, issue="Wildcard action permissions",
                description="An Allow statement grants every AWS API action.",
                recommendation="Replace Action '*' with the minimum set of required API actions.",
                statement_id=sid, actions=actions, resources=resources,
            ))
            checks.append({"control_id": "IAM-002", "statement": sid, "status": "FAIL"})

        service_wildcards = sorted(action for action in actions if action != "*" and action.endswith(":*"))
        if service_wildcards:
            findings.append(_finding(
                severity="HIGH", control_id="IAM-003", category="Action scope",
                resource=resource_name, issue="Service-wide wildcard permissions",
                description=f"The statement grants every action in: {', '.join(service_wildcards)}.",
                recommendation="Replace service wildcards with the exact read or write actions required by the workload.",
                statement_id=sid, actions=service_wildcards, resources=resources,
            ))
            checks.append({"control_id": "IAM-003", "statement": sid, "status": "FAIL"})

        if not_actions:
            severity = "HIGH" if wildcard_resource else "MEDIUM"
            findings.append(_finding(
                severity=severity, control_id="IAM-004", category="Action scope",
                resource=resource_name, issue="Broad Allow statement uses NotAction",
                description="NotAction in an Allow statement grants every action except the exclusions and is difficult to reason about safely.",
                recommendation="Use an explicit Action allow list. Retain NotAction only when the design is intentional and tightly constrained.",
                statement_id=sid, actions=not_actions, resources=resources,
            ))
            checks.append({"control_id": "IAM-004", "statement": sid, "status": "FAIL"})

        escalation = sorted(lower_actions & PRIVILEGE_ESCALATION_ACTIONS)
        if escalation and wildcard_resource:
            findings.append(_finding(
                severity="CRITICAL", control_id="IAM-005", category="Privilege escalation",
                resource=resource_name, issue="IAM privilege-escalation actions apply to all resources",
                description=f"Powerful identity or policy-management actions are unrestricted: {', '.join(escalation)}.",
                recommendation="Restrict these actions to approved identities or policies and require permission boundaries or conditions.",
                statement_id=sid, actions=escalation, resources=resources,
            ))
            checks.append({"control_id": "IAM-005", "statement": sid, "status": "FAIL"})

        sensitive = sorted(lower_actions & HIGH_IMPACT_WILDCARD_RESOURCE_ACTIONS)
        if sensitive and wildcard_resource:
            severity = "CRITICAL" if "iam:passrole" in sensitive else "HIGH"
            findings.append(_finding(
                severity=severity, control_id="IAM-006", category="Resource scope",
                resource=resource_name, issue="High-impact actions use wildcard resources",
                description=f"Sensitive actions can target every applicable resource: {', '.join(sensitive)}.",
                recommendation="Scope the statement to explicit resource ARNs and add conditions such as iam:PassedToService where appropriate.",
                statement_id=sid, actions=sensitive, resources=resources,
            ))
            checks.append({"control_id": "IAM-006", "statement": sid, "status": "FAIL"})

        # Resource '*' alone is not automatically a defect: many List/Describe APIs do not support ARN scoping.
        if wildcard_resource and not ("*" in actions or service_wildcards or escalation or sensitive):
            checks.append({
                "control_id": "IAM-RESOURCE-SCOPE",
                "statement": sid,
                "status": "REVIEW" if not conditions else "PASS",
                "note": "Wildcard Resource observed; no high-impact resource-scopeable action matched.",
            })

    findings.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 0), reverse=True)
    return {
        "findings": findings,
        "statement_count": len(statements),
        "allow_statement_count": allow_statements,
        "checks": checks,
    }


def scan_iam_policy(policy_document: dict[str, Any], resource_name: str = "IAM Policy") -> list[Finding]:
    """Backward-compatible finding-only API."""
    return scan_iam_policy_detailed(policy_document, resource_name)["findings"]


def scan_role_trust_policy_detailed(policy_document: dict[str, Any], role_name: str) -> dict[str, Any]:
    findings: list[Finding] = []
    statements = _as_list(policy_document.get("Statement", []))
    checks: list[dict[str, Any]] = []

    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict) or str(statement.get("Effect", "")).lower() != "allow":
            continue
        actions = _strings(statement.get("Action"))
        if not any(action in {"sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:*", "*"} for action in actions):
            continue

        sid = _statement_id(statement, index)
        principal = statement.get("Principal", {})
        values: list[str] = []
        if principal == "*":
            values = ["*"]
        elif isinstance(principal, dict):
            for value in principal.values():
                values.extend(_strings(value))
        conditions = statement.get("Condition") or {}

        if "*" in values:
            findings.append(Finding(
                severity="CRITICAL", service="IAM", resource=f"IAM Role: {role_name}",
                issue="Public role trust relationship",
                description="The role trust policy allows any principal to request role assumption.",
                recommendation="Restrict Principal to explicitly trusted AWS accounts, roles, services, or federated providers and add conditions.",
                control_id="IAM-TRUST-001", category="Role trust",
                evidence={"statement": sid, "principal": values, "actions": actions},
            ))
            checks.append({"control_id": "IAM-TRUST-001", "statement": sid, "status": "FAIL"})

        root_accounts = [value for value in values if value.endswith(":root") and value.startswith("arn:aws:iam::")]
        if root_accounts and not conditions:
            findings.append(Finding(
                severity="MEDIUM", service="IAM", resource=f"IAM Role: {role_name}",
                issue="Account-root principal trusted without conditions",
                description=f"The role trusts an entire AWS account without a limiting condition: {', '.join(root_accounts)}.",
                recommendation="Trust a specific role ARN where possible, or add ExternalId, PrincipalArn, organization, or source-account conditions.",
                control_id="IAM-TRUST-002", category="Role trust",
                evidence={"statement": sid, "principal": root_accounts, "actions": actions},
            ))
            checks.append({"control_id": "IAM-TRUST-002", "statement": sid, "status": "FAIL"})

        if not values:
            checks.append({"control_id": "IAM-TRUST-PARSE", "statement": sid, "status": "REVIEW"})

    return {"findings": findings, "statement_count": len(statements), "checks": checks}


def scan_role_trust_policy(policy_document: dict[str, Any], role_name: str) -> list[Finding]:
    return scan_role_trust_policy_detailed(policy_document, role_name)["findings"]
