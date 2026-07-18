"""Identity-to-policy utilities.

Kept as a compatibility layer. Identity discovery already returns attached and
inline policies, so this function no longer makes duplicate AWS API calls.
"""

from __future__ import annotations

from typing import Any


def map_identities_to_policies(identities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for identity in identities:
        identity["policies"] = [
            policy["name"] for policy in identity.get("effective_policies", [])
        ]
    return identities
