"""FastAPI application entry point."""
from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.models import AnalysisRequest, ComplianceReport, ResourceConfig, ResourceType
from app.agents.graph import run_compliance_scan
from app.rag.policy_store import PolicyStore


# ---------------------------------------------------------------------------
# Application state
# ---------------------------------------------------------------------------

_policy_store: Optional[PolicyStore] = None
_llm = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _policy_store, _llm

    _policy_store = PolicyStore()

    api_key = os.getenv("ANTHROPIC_API_KEY")
    if api_key:
        from langchain_anthropic import ChatAnthropic
        _llm = ChatAnthropic(
            model="claude-haiku-4-5-20251001",
            api_key=api_key,
            max_tokens=512,
        )

    yield


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Cloud Infrastructure Compliance Agent",
    description=(
        "Multi-agent compliance checker that uses semantic RAG retrieval (FAISS + sentence-transformers) "
        "and a LangGraph state machine to evaluate cloud resources against security policies. "
        "Optionally enhanced with Claude for natural-language executive summaries."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health", tags=["meta"])
async def health() -> Dict[str, str]:
    llm_mode = "claude" if _llm else "deterministic"
    embeddings_mode = "faiss" if os.getenv("MOCK_EMBEDDINGS", "0") != "1" else "keyword"
    return {"status": "healthy", "llm_mode": llm_mode, "embeddings_mode": embeddings_mode}


@app.post("/analyze", response_model=ComplianceReport, tags=["compliance"])
async def analyze_resources(request: AnalysisRequest) -> ComplianceReport:
    """Run a compliance scan over a set of infrastructure resource configurations.

    Returns a structured report with all policy violations, severity breakdown,
    and prioritised remediation recommendations.
    """
    if not _policy_store:
        raise HTTPException(status_code=503, detail="Policy store not initialised")

    scan_id = request.scan_id or str(uuid.uuid4())
    report_dict = await run_compliance_scan(
        resources=request.resources,
        policy_store=_policy_store,
        llm=_llm,
        scan_id=scan_id,
    )
    return ComplianceReport(**report_dict)


@app.get("/policies", tags=["compliance"])
async def list_policies(resource_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """List all compliance policies, optionally filtered by resource type."""
    from app.data.policies import COMPLIANCE_POLICIES

    policies = COMPLIANCE_POLICIES
    if resource_type:
        try:
            rt = ResourceType(resource_type)
            policies = [p for p in policies if rt in p.resource_types]
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Unknown resource type: {resource_type!r}")

    return [p.model_dump() for p in policies]


@app.get("/sample", tags=["demo"])
async def get_sample_resources() -> List[Dict[str, Any]]:
    """Return sample infrastructure configurations useful for testing the /analyze endpoint."""
    from app.data.sample_resources import SAMPLE_RESOURCES
    return [r.model_dump() for r in SAMPLE_RESOURCES]


@app.post("/demo", response_model=ComplianceReport, tags=["demo"])
async def run_demo() -> ComplianceReport:
    """Run a compliance scan against the built-in sample resources."""
    if not _policy_store:
        raise HTTPException(status_code=503, detail="Policy store not initialised")

    from app.data.sample_resources import SAMPLE_RESOURCES

    report_dict = await run_compliance_scan(
        resources=SAMPLE_RESOURCES,
        policy_store=_policy_store,
        llm=_llm,
        scan_id=f"demo-{uuid.uuid4().hex[:8]}",
    )
    return ComplianceReport(**report_dict)
