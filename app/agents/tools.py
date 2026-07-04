"""LangChain tools for the compliance agent."""
from __future__ import annotations

import json
from typing import TYPE_CHECKING

from langchain_core.tools import tool

if TYPE_CHECKING:
    from app.rag.policy_store import PolicyStore


_policy_store: "PolicyStore | None" = None


def configure_tools(policy_store: "PolicyStore") -> None:
    global _policy_store
    _policy_store = policy_store


@tool
def search_policies(resource_type: str, keywords: str) -> str:
    """Search for compliance policies by resource type and keyword description.

    Args:
        resource_type: One of compute, storage, network, database, iam, logging.
        keywords: Free-text description of the concern to search for.

    Returns:
        JSON list of matching policy objects.
    """
    if _policy_store is None:
        return json.dumps({"error": "Policy store not initialised"})

    from app.models import ResourceConfig, ResourceType

    try:
        rt = ResourceType(resource_type)
    except ValueError:
        return json.dumps({"error": f"Unknown resource_type: {resource_type!r}"})

    dummy = ResourceConfig(name=keywords, type=rt, properties={})
    policies = _policy_store.get_policies_for_resource(dummy, top_k=5)
    return json.dumps(
        [{"id": p.id, "name": p.name, "severity": p.severity.value, "description": p.description} for p in policies],
        indent=2,
    )


@tool
def evaluate_resource(resource_json: str, policy_id: str) -> str:
    """Check a single resource against a specific policy rule.

    Args:
        resource_json: JSON string of a ResourceConfig-compatible object.
        policy_id: Policy identifier (e.g. 'NET-001', 'DB-002').

    Returns:
        JSON with 'compliant' bool and optional 'violation' description.
    """
    from app.data.policies import POLICY_CHECKS
    from app.models import ResourceConfig

    try:
        data = json.loads(resource_json)
        resource = ResourceConfig(**data)
    except Exception as exc:
        return json.dumps({"error": f"Invalid resource JSON: {exc}"})

    check_fn = POLICY_CHECKS.get(policy_id)
    if check_fn is None:
        return json.dumps({"error": f"No check registered for policy {policy_id!r}"})

    violation = check_fn(resource)
    return json.dumps(
        {"compliant": violation is None, "violation": violation},
        indent=2,
    )


@tool
def list_all_policies(resource_type: str = "") -> str:
    """List all available compliance policies, optionally filtered by resource type.

    Args:
        resource_type: Optional filter. Empty string returns all policies.

    Returns:
        JSON array of policy summaries.
    """
    from app.data.policies import COMPLIANCE_POLICIES
    from app.models import ResourceType

    policies = COMPLIANCE_POLICIES
    if resource_type:
        try:
            rt = ResourceType(resource_type)
            policies = [p for p in policies if rt in p.resource_types]
        except ValueError:
            pass

    return json.dumps(
        [
            {
                "id": p.id,
                "name": p.name,
                "severity": p.severity.value,
                "resource_types": [rt.value for rt in p.resource_types],
            }
            for p in policies
        ],
        indent=2,
    )
