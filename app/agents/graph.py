"""LangGraph compliance checking agent.

Graph layout:
    START -> retrieve_policies -> evaluate_compliance -> generate_report -> END

- retrieve_policies: RAG lookup — for each resource, retrieve applicable policies.
- evaluate_compliance: Deterministic rule checks (no LLM required).
- generate_report: Compile findings; optionally enhance summary with Claude.
"""
from __future__ import annotations

import json
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from langgraph.graph import StateGraph, START, END
from typing_extensions import TypedDict

if TYPE_CHECKING:
    from app.rag.policy_store import PolicyStore


# ---------------------------------------------------------------------------
# State definition
# ---------------------------------------------------------------------------

class ComplianceState(TypedDict):
    scan_id: str
    resources: List[Dict[str, Any]]          # serialised ResourceConfig dicts
    resource_policy_map: Dict[str, List[str]] # resource_id -> [policy_id, ...]
    violations: List[Dict[str, Any]]          # serialised Violation dicts
    report: Optional[Dict[str, Any]]          # serialised ComplianceReport


# ---------------------------------------------------------------------------
# Node implementations
# ---------------------------------------------------------------------------

def _retrieve_policies(state: ComplianceState, policy_store: "PolicyStore") -> dict:
    from app.models import ResourceConfig

    mapping: Dict[str, List[str]] = {}
    for raw in state["resources"]:
        resource = ResourceConfig(**raw)
        policies = policy_store.get_policies_for_resource(resource)
        mapping[resource.id] = [p.id for p in policies]

    return {"resource_policy_map": mapping}


def _evaluate_compliance(state: ComplianceState) -> dict:
    from app.data.policies import COMPLIANCE_POLICIES, POLICY_CHECKS
    from app.models import ResourceConfig

    policy_index = {p.id: p for p in COMPLIANCE_POLICIES}
    violations: List[Dict[str, Any]] = []

    for raw in state["resources"]:
        resource = ResourceConfig(**raw)
        policy_ids = state["resource_policy_map"].get(resource.id, [])

        for pid in policy_ids:
            check_fn = POLICY_CHECKS.get(pid)
            if check_fn is None:
                continue
            description = check_fn(resource)
            if description is None:
                continue
            policy = policy_index[pid]
            violations.append(
                {
                    "resource_id": resource.id,
                    "resource_name": resource.name,
                    "resource_type": resource.type.value,
                    "policy_id": policy.id,
                    "policy_name": policy.name,
                    "severity": policy.severity.value,
                    "description": description,
                    "remediation": policy.remediation,
                }
            )

    return {"violations": violations}


def _generate_report(state: ComplianceState, llm=None) -> dict:
    violations = state["violations"]
    resources = state["resources"]
    scan_id = state["scan_id"]

    severity_counts = dict(Counter(v["severity"] for v in violations))
    violated_ids = {v["resource_id"] for v in violations}
    compliant_count = sum(1 for r in resources if r["id"] not in violated_ids)

    summary = _llm_summary(violations, resources, llm) if llm else _template_summary(
        severity_counts, len(resources), compliant_count
    )
    recommendations = _top_recommendations(violations)

    report = {
        "scan_id": scan_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_resources": len(resources),
        "compliant_resources": compliant_count,
        "violation_count": len(violations),
        "violations": violations,
        "severity_counts": severity_counts,
        "summary": summary,
        "recommendations": recommendations,
    }
    return {"report": report}


# ---------------------------------------------------------------------------
# Summary helpers
# ---------------------------------------------------------------------------

def _template_summary(severity_counts: dict, total: int, compliant: int) -> str:
    critical = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    medium = severity_counts.get("medium", 0)
    parts = [f"Scanned {total} resources; {compliant} fully compliant."]
    if critical:
        parts.append(f"{critical} CRITICAL violation(s) require immediate remediation.")
    if high:
        parts.append(f"{high} HIGH severity finding(s) should be addressed within 24 hours.")
    if medium:
        parts.append(f"{medium} MEDIUM severity finding(s) should be scheduled for near-term remediation.")
    if not (critical or high or medium):
        parts.append("No significant violations detected.")
    return " ".join(parts)


def _llm_summary(violations: list, resources: list, llm) -> str:
    from langchain_core.messages import HumanMessage

    top = violations[:8]
    formatted = "\n".join(
        f"- [{v['severity'].upper()}] {v['resource_name']} / {v['policy_name']}: {v['description']}"
        for v in top
    )
    prompt = (
        f"You are a cloud security analyst. Summarize the following compliance scan findings "
        f"in 2-3 sentences for an engineering executive. Be specific about risk impact.\n\n"
        f"Resources scanned: {len(resources)}\n"
        f"Violations found: {len(violations)}\n\n"
        f"Top findings:\n{formatted}\n\n"
        f"Executive summary:"
    )
    try:
        response = llm.invoke([HumanMessage(content=prompt)])
        return response.content.strip()
    except Exception:
        severity_counts = dict(Counter(v["severity"] for v in violations))
        violated_ids = {v["resource_id"] for v in violations}
        compliant = sum(1 for r in resources if r["id"] not in violated_ids)
        return _template_summary(severity_counts, len(resources), compliant)


def _top_recommendations(violations: list) -> list[str]:
    ordered = sorted(
        violations,
        key=lambda v: ["critical", "high", "medium", "low"].index(v["severity"]),
    )
    seen_policies: set[str] = set()
    recs: list[str] = []
    for v in ordered:
        if v["policy_id"] not in seen_policies:
            label = v["severity"].upper()
            recs.append(f"[{label}] {v['resource_name']}: {v['remediation']}")
            seen_policies.add(v["policy_id"])
        if len(recs) >= 5:
            break
    return recs


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

def build_compliance_graph(policy_store: "PolicyStore", llm=None):
    """Compile and return the LangGraph compliance checking state machine."""
    graph = StateGraph(ComplianceState)

    graph.add_node("retrieve_policies", lambda s: _retrieve_policies(s, policy_store))
    graph.add_node("evaluate_compliance", _evaluate_compliance)
    graph.add_node("generate_report", lambda s: _generate_report(s, llm))

    graph.add_edge(START, "retrieve_policies")
    graph.add_edge("retrieve_policies", "evaluate_compliance")
    graph.add_edge("evaluate_compliance", "generate_report")
    graph.add_edge("generate_report", END)

    return graph.compile()


# ---------------------------------------------------------------------------
# Convenience runner
# ---------------------------------------------------------------------------

async def run_compliance_scan(
    resources: list,
    policy_store: "PolicyStore",
    llm=None,
    scan_id: str | None = None,
) -> dict:
    """Run a compliance scan and return the final ComplianceReport dict."""
    compiled = build_compliance_graph(policy_store, llm)
    result = await compiled.ainvoke(
        {
            "scan_id": scan_id or str(uuid.uuid4()),
            "resources": [r.model_dump() if hasattr(r, "model_dump") else r for r in resources],
            "resource_policy_map": {},
            "violations": [],
            "report": None,
        }
    )
    return result["report"]
