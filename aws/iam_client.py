"""AWS IAM API helpers."""

from __future__ import annotations

from typing import Any

import boto3

from config import AWS_REGION

_iam = boto3.client("iam", region_name=AWS_REGION)


def get_all_policies(scope: str = "All") -> list[dict[str, Any]]:
    """Return IAM managed policy metadata.

    This helper is retained for diagnostics. The real audit scans only policies
    attached to discovered identities, not every AWS-managed policy definition.
    """
    policies: list[dict[str, Any]] = []
    paginator = _iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope=scope):
        policies.extend(page.get("Policies", []))
    return policies


def get_policy_document(policy: dict[str, Any] | str) -> dict[str, Any]:
    """Return the default version document for a managed policy."""
    arn = policy if isinstance(policy, str) else policy["Arn"]
    metadata = _iam.get_policy(PolicyArn=arn)["Policy"]
    version = _iam.get_policy_version(
        PolicyArn=arn,
        VersionId=metadata["DefaultVersionId"],
    )
    document = version["PolicyVersion"]["Document"]
    if not isinstance(document, dict):
        raise TypeError(f"Unexpected policy document type for {arn}: {type(document)}")
    return document
