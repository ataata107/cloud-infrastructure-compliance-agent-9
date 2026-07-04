# Cloud Infrastructure Compliance Agent

An end-to-end **agentic AI system** that evaluates cloud infrastructure configurations against a library of security and compliance policies. It combines semantic retrieval (FAISS + sentence-transformers), a LangGraph multi-node state machine, and an optional Claude-powered summary layer into a FastAPI service.

## Architecture

```
POST /analyze
     │
     ▼
┌──────────────────────────────────────────────────────────────┐
│                    LangGraph State Machine                    │
│                                                              │
│  ┌──────────────────┐    ┌──────────────────────────────┐   │
│  │ retrieve_policies│───▶│    evaluate_compliance       │   │
│  │                  │    │                              │   │
│  │ FAISS semantic   │    │ Deterministic rule checks    │   │
│  │ search over 13+  │    │ (zero LLM dependency)        │   │
│  │ policy embeddings│    └──────────────┬───────────────┘   │
│  └──────────────────┘                   │                   │
│                               conditional edge               │
│                          (any CRITICAL violations?)          │
│                         yes ──────┤──────── no              │
│                          ▼        │          ▼              │
│             ┌─────────────────┐   │  ┌───────────────────┐  │
│             │ escalate_critical│   │  │  generate_report  │  │
│             │                 │   │  │                   │  │
│             │ Immediate action│   │  │ Template summary  │  │
│             │ items per unique│   │  │ OR Claude summary │  │
│             │ critical policy │   │  └─────────┬─────────┘  │
│             └────────┬────────┘   │            │            │
│                      └────────────┴────────────┘            │
└──────────────────────────────────────────────────────────────┘
     │
     ▼
ComplianceReport (violations, severity counts, recommendations, immediate_actions)
```

### Key components

| Component | Technology | Purpose |
|---|---|---|
| Policy store | FAISS + `sentence-transformers/all-MiniLM-L6-v2` | Semantic retrieval of relevant policies per resource |
| Compliance graph | LangGraph `StateGraph` | Orchestrates retrieve → evaluate → report pipeline |
| Rule engine | Pure Python check functions | Deterministic policy evaluation, no LLM required |
| LLM layer (optional) | `langchain-anthropic` / Claude | Natural-language executive summary generation |
| Streaming | LangGraph `astream` + FastAPI `StreamingResponse` | SSE progress events as each graph node completes |
| API | FastAPI + Pydantic v2 | REST interface with OpenAPI docs |

## Policies covered

| ID | Severity | Area |
|---|---|---|
| NET-001 | CRITICAL | SSH open to internet |
| NET-002 | CRITICAL | RDP open to internet |
| NET-003 | MEDIUM | VPC flow logs disabled |
| STG-001 | HIGH | S3 public access not blocked |
| STG-002 | HIGH | Storage not encrypted at rest |
| DB-001 | CRITICAL | Database publicly accessible |
| DB-002 | HIGH | Database not encrypted at rest |
| DB-003 | MEDIUM | Insufficient backup retention |
| CMT-001 | HIGH | IMDSv2 not enforced on EC2 |
| CMT-002 | MEDIUM | Public IP on production instance |
| IAM-001 | CRITICAL | MFA not enabled |
| IAM-002 | HIGH | Wildcard IAM permissions |
| LOG-001 | HIGH | CloudTrail not enabled / no integrity validation |

## Quick start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure (optional — works without API key)
cp .env.example .env
# Add ANTHROPIC_API_KEY for Claude-enhanced summaries

# 3. Start the server
uvicorn app.main:app --reload

# 4. Run the demo scan (pre-built sample resources with known violations)
curl -s -X POST http://localhost:8000/demo | python3 -m json.tool

# 5. Watch the scan stream in real-time (SSE)
curl -N -s -X POST http://localhost:8000/stream \
  -H "Content-Type: application/json" \
  -d '{"resources": [{"id": "sg-1", "name": "prod-sg", "type": "network", "properties": {"ingress_rules": [{"port": "22", "cidr": "0.0.0.0/0"}]}}]}'

# 6. View API docs
open http://localhost:8000/docs
```

### Run a custom scan

```bash
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "resources": [
      {
        "id": "sg-123",
        "name": "prod-web-sg",
        "type": "network",
        "region": "us-east-1",
        "properties": {
          "ingress_rules": [{"port": "22", "cidr": "0.0.0.0/0"}],
          "flow_logs_enabled": false
        },
        "tags": {"Environment": "production"}
      },
      {
        "id": "rds-456",
        "name": "prod-db",
        "type": "database",
        "properties": {
          "publicly_accessible": true,
          "storage_encrypted": false,
          "backup_retention_days": 1
        }
      }
    ]
  }' | python3 -m json.tool
```

### Example response

```json
{
  "scan_id": "8f2a...",
  "timestamp": "2025-07-04T00:00:00+00:00",
  "total_resources": 2,
  "compliant_resources": 0,
  "violation_count": 5,
  "severity_counts": {"critical": 2, "high": 2, "medium": 1},
  "summary": "Scanned 2 resources; 0 fully compliant. 2 CRITICAL violation(s) require immediate remediation. ...",
  "recommendations": [
    "[CRITICAL] prod-web-sg: Restrict SSH to known IP CIDR ranges ...",
    "[CRITICAL] prod-db: Set publicly_accessible=false ...",
    "[HIGH] prod-db: Enable storage encryption ..."
  ],
  "violations": [...]
}
```

### Streaming scan (SSE)

The `/stream` endpoint emits Server-Sent Events so a client can display live progress as the LangGraph pipeline advances through its nodes:

```
data: {"event": "scan_started", "scan_id": "abc123", "resource_count": 2}

data: {"event": "policies_retrieved", "resources_mapped": 2, "total_policy_refs": 8}

data: {"event": "evaluation_complete", "violation_count": 4, "severity_breakdown": {"critical": 2, "high": 2}}

# Only emitted when CRITICAL violations are present:
data: {"event": "escalation_triggered", "critical_action_count": 2, "immediate_actions": ["IMMEDIATE [prod-sg] — ...", ...]}

data: {"event": "complete", "report": { ... full ComplianceReport ... }}
```

## Running tests

```bash
# Unit + integration tests (uses keyword retrieval, no model download)
MOCK_EMBEDDINGS=1 pytest tests/ -v

# With real FAISS embeddings (downloads ~80MB model on first run)
pytest tests/ -v
```

## Project structure

```
app/
├── main.py                  # FastAPI app, lifespan startup
├── models.py                # Pydantic models (ResourceConfig, ComplianceReport, …)
├── agents/
│   ├── graph.py             # LangGraph StateGraph definition and runner
│   └── tools.py             # LangChain @tool decorators for agent use
├── rag/
│   └── policy_store.py      # FAISS-backed semantic policy retrieval
└── data/
    ├── policies.py          # Policy definitions + deterministic check functions
    └── sample_resources.py  # Demo infrastructure configurations
tests/
└── test_compliance.py       # Unit tests (policy checks) + integration tests (graph)
```

## Design notes

**Why LangGraph instead of a plain pipeline?** The state machine makes it easy to add parallel branches (e.g. concurrent policy retrieval per resource type), conditional edges, or human-in-the-loop review steps — without restructuring the business logic. It also exposes `astream` for free, enabling the SSE endpoint with no additional synchronization code.

**Why conditional routing?** After evaluating compliance, the graph dynamically routes based on violation severity: CRITICAL findings trigger a dedicated `escalate_critical` node that generates targeted `immediate_actions` — distinct from general `recommendations` — before the final report is assembled. Non-critical scans skip this node entirely. This `add_conditional_edges` pattern lets each severity tier have its own downstream logic without branching inside a single monolithic function.

**Why SSE streaming?** Long compliance scans across many resources can take several seconds. The `/stream` endpoint lets a dashboard show incremental progress (retrieved → evaluated → complete) by consuming the `astream` output from LangGraph one node at a time, without polling or websockets.

**Why deterministic rule checks?** Compliance decisions must be auditable. The LLM layer generates human-friendly descriptions but never controls the pass/fail verdict — that stays in pure Python functions where each check can be unit-tested in isolation.

**Why FAISS over a hosted vector DB?** FAISS runs in-process with no external dependencies, which keeps the demo self-contained. The `PolicyStore` interface abstracts the retrieval backend; swapping to pgvector or a cloud vector DB requires only changing that class.
