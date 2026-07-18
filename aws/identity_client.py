"""Discover IAM users, roles, attached policies, inline policies, groups, and trust policies."""

from __future__ import annotations

from typing import Any, Callable

import boto3
from botocore.exceptions import ClientError

from config import AWS_REGION

_iam = boto3.client("iam", region_name=AWS_REGION)


def _warn(operation: str, identity: str, error: ClientError) -> None:
    code = error.response.get("Error", {}).get("Code", "ClientError")
    print(f"Warning: {operation} unavailable for {identity} ({code}); continuing.")


def _paginate(operation: str, result_key: str, **kwargs: Any) -> list[Any]:
    values: list[Any] = []
    paginator = _iam.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        values.extend(page.get(result_key, []))
    return values


def get_users() -> list[dict[str, Any]]:
    return _paginate("list_users", "Users")


def get_roles() -> list[dict[str, Any]]:
    return _paginate("list_roles", "Roles")


def get_user_managed_policies(username: str) -> list[dict[str, str]]:
    try:
        policies = _paginate(
            "list_attached_user_policies",
            "AttachedPolicies",
            UserName=username,
        )
        return [
            {"name": p["PolicyName"], "arn": p["PolicyArn"], "source": "managed"}
            for p in policies
        ]
    except ClientError as error:
        _warn("attached user policies", username, error)
        return []


def get_role_managed_policies(role_name: str) -> list[dict[str, str]]:
    try:
        policies = _paginate(
            "list_attached_role_policies",
            "AttachedPolicies",
            RoleName=role_name,
        )
        return [
            {"name": p["PolicyName"], "arn": p["PolicyArn"], "source": "managed"}
            for p in policies
        ]
    except ClientError as error:
        _warn("attached role policies", role_name, error)
        return []


def get_user_inline_policies(username: str) -> list[dict[str, Any]]:
    try:
        names = _paginate("list_user_policies", "PolicyNames", UserName=username)
        return [
            {
                "name": name,
                "arn": None,
                "source": "inline",
                "document": _iam.get_user_policy(
                    UserName=username,
                    PolicyName=name,
                )["PolicyDocument"],
            }
            for name in names
        ]
    except ClientError as error:
        _warn("inline user policies", username, error)
        return []


def get_role_inline_policies(role_name: str) -> list[dict[str, Any]]:
    try:
        names = _paginate("list_role_policies", "PolicyNames", RoleName=role_name)
        return [
            {
                "name": name,
                "arn": None,
                "source": "inline",
                "document": _iam.get_role_policy(
                    RoleName=role_name,
                    PolicyName=name,
                )["PolicyDocument"],
            }
            for name in names
        ]
    except ClientError as error:
        _warn("inline role policies", role_name, error)
        return []


def get_group_managed_policies(group_name: str) -> list[dict[str, str]]:
    try:
        policies = _paginate(
            "list_attached_group_policies",
            "AttachedPolicies",
            GroupName=group_name,
        )
        return [
            {
                "name": p["PolicyName"],
                "arn": p["PolicyArn"],
                "source": "group_managed",
                "group": group_name,
            }
            for p in policies
        ]
    except ClientError as error:
        _warn("attached group policies", group_name, error)
        return []


def get_group_inline_policies(group_name: str) -> list[dict[str, Any]]:
    try:
        names = _paginate("list_group_policies", "PolicyNames", GroupName=group_name)
        return [
            {
                "name": name,
                "arn": None,
                "source": "group_inline",
                "group": group_name,
                "document": _iam.get_group_policy(
                    GroupName=group_name,
                    PolicyName=name,
                )["PolicyDocument"],
            }
            for name in names
        ]
    except ClientError as error:
        _warn("inline group policies", group_name, error)
        return []


def get_user_groups(username: str) -> list[dict[str, Any]]:
    try:
        groups = _paginate("list_groups_for_user", "Groups", UserName=username)
        return [
            {
                "name": g["GroupName"],
                "arn": g["Arn"],
                "managed_policies": get_group_managed_policies(g["GroupName"]),
                "inline_policies": get_group_inline_policies(g["GroupName"]),
            }
            for g in groups
        ]
    except ClientError as error:
        _warn("user groups", username, error)
        return []


def get_all_identities() -> list[dict[str, Any]]:
    """Return complete user/role inventory without failing the whole scan on one denied API."""
    identities: list[dict[str, Any]] = []

    for user in get_users():
        name = user["UserName"]
        groups = get_user_groups(name)
        managed_policies = get_user_managed_policies(name)
        inline_policies = get_user_inline_policies(name)
        inherited_policies = [
            policy
            for group in groups
            for policy in group.get("managed_policies", []) + group.get("inline_policies", [])
        ]
        identities.append(
            {
                "type": "USER",
                "name": name,
                "arn": user["Arn"],
                "created": user["CreateDate"].isoformat(),
                "groups": groups,
                "managed_policies": managed_policies,
                "inline_policies": inline_policies,
                "effective_policies": managed_policies + inline_policies + inherited_policies,
            }
        )

    for role in get_roles():
        name = role["RoleName"]
        managed_policies = get_role_managed_policies(name)
        inline_policies = get_role_inline_policies(name)
        identities.append(
            {
                "type": "ROLE",
                "name": name,
                "arn": role["Arn"],
                "created": role["CreateDate"].isoformat(),
                "trust_policy": role.get("AssumeRolePolicyDocument", {}),
                "managed_policies": managed_policies,
                "inline_policies": inline_policies,
                "effective_policies": managed_policies + inline_policies,
            }
        )

    return identities
