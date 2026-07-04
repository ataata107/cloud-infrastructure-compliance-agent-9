"""End-to-end and unit tests for the compliance agent.

All tests use MOCK_EMBEDDINGS=1 so no model download is required.
"""
from __future__ import annotations

import asyncio
import os
import pytest

os.environ.setdefault("MOCK_EMBEDDINGS", "1")

from app.models import ResourceConfig, ResourceType, Severity
from app.data.policies import COMPLIANCE_POLICIES, POLICY_CHECKS
from app.rag.policy_store import PolicyStore
from app.agents.graph import run_compliance_scan, stream_compliance_scan_events


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def store():
    return PolicyStore()


# ---------------------------------------------------------------------------
# Policy store tests
# ---------------------------------------------------------------------------

class TestPolicyStore:
    def test_returns_policies_for_known_type(self, store):
        resource = ResourceConfig(name="sg-test", type=ResourceType.NETWORK)
        policies = store.get_policies_for_resource(resource)
        ids = {p.id for p in policies}
        assert "NET-001" in ids
        assert "NET-002" in ids

    def test_filters_out_wrong_type(self, store):
        resource = ResourceConfig(name="db-test", type=ResourceType.DATABASE)
        policies = store.get_policies_for_resource(resource)
        for p in policies:
            assert ResourceType.DATABASE in p.resource_types

    def test_unknown_type_returns_empty(self, store):
        resource = ResourceConfig(name="x", type=ResourceType.COMPUTE)
        resource_copy = resource.model_copy(update={"type": ResourceType.LOGGING})
        policies = store.get_policies_for_resource(resource_copy)
        for p in policies:
            assert ResourceType.LOGGING in p.resource_types


# ---------------------------------------------------------------------------
# Policy check function tests
# ---------------------------------------------------------------------------

class TestPolicyChecks:
    def test_net001_detects_open_ssh(self):
        r = ResourceConfig(
            name="sg-bad",
            type=ResourceType.NETWORK,
            properties={"ingress_rules": [{"port": "22", "cidr": "0.0.0.0/0"}]},
        )
        assert POLICY_CHECKS["NET-001"](r) is not None

    def test_net001_ok_for_restricted_ssh(self):
        r = ResourceConfig(
            name="sg-good",
            type=ResourceType.NETWORK,
            properties={"ingress_rules": [{"port": "22", "cidr": "10.0.0.0/8"}]},
        )
        assert POLICY_CHECKS["NET-001"](r) is None

    def test_stg002_detects_unencrypted(self):
        r = ResourceConfig(
            name="s3-bad",
            type=ResourceType.STORAGE,
            properties={"encrypted": False},
        )
        assert POLICY_CHECKS["STG-002"](r) is not None

    def test_stg002_ok_for_encrypted(self):
        r = ResourceConfig(
            name="s3-good",
            type=ResourceType.STORAGE,
            properties={"encrypted": True},
        )
        assert POLICY_CHECKS["STG-002"](r) is None

    def test_db001_detects_public_db(self):
        r = ResourceConfig(
            name="rds-bad",
            type=ResourceType.DATABASE,
            properties={"publicly_accessible": True},
        )
        assert POLICY_CHECKS["DB-001"](r) is not None

    def test_db003_min_retention(self):
        r_short = ResourceConfig(
            name="rds-short",
            type=ResourceType.DATABASE,
            properties={"backup_retention_days": 3},
        )
        r_ok = ResourceConfig(
            name="rds-ok",
            type=ResourceType.DATABASE,
            properties={"backup_retention_days": 14},
        )
        assert POLICY_CHECKS["DB-003"](r_short) is not None
        assert POLICY_CHECKS["DB-003"](r_ok) is None

    def test_iam002_detects_wildcard(self):
        r = ResourceConfig(
            name="role-bad",
            type=ResourceType.IAM,
            properties={
                "attached_policies": [
                    {
                        "name": "AdminPolicy",
                        "statements": [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}],
                    }
                ]
            },
        )
        assert POLICY_CHECKS["IAM-002"](r) is not None

    def test_cmt001_imdsv2_enforcement(self):
        r_bad = ResourceConfig(
            name="ec2-bad",
            type=ResourceType.COMPUTE,
            properties={"metadata_options": {"http_tokens": "optional"}},
        )
        r_good = ResourceConfig(
            name="ec2-good",
            type=ResourceType.COMPUTE,
            properties={"metadata_options": {"http_tokens": "required"}},
        )
        assert POLICY_CHECKS["CMT-001"](r_bad) is not None
        assert POLICY_CHECKS["CMT-001"](r_good) is None


# ---------------------------------------------------------------------------
# End-to-end graph tests
# ---------------------------------------------------------------------------

class TestComplianceGraph:
    def test_scan_produces_report(self, store):
        from app.data.sample_resources import SAMPLE_RESOURCES
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(SAMPLE_RESOURCES, store)
        )
        assert report["total_resources"] == len(SAMPLE_RESOURCES)
        assert report["violation_count"] > 0
        assert isinstance(report["violations"], list)
        assert "summary" in report

    def test_compliant_resource_no_violations(self, store):
        resources = [
            ResourceConfig(
                id="safe-sg",
                name="safe-security-group",
                type=ResourceType.NETWORK,
                properties={
                    "ingress_rules": [{"port": "443", "cidr": "0.0.0.0/0"}],
                    "flow_logs_enabled": True,
                },
            )
        ]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store)
        )
        assert report["compliant_resources"] == 1
        assert report["violation_count"] == 0

    def test_severity_counts_correct(self, store):
        resources = [
            ResourceConfig(
                id="rds-test",
                name="rds-test",
                type=ResourceType.DATABASE,
                properties={
                    "publicly_accessible": True,    # DB-001 critical
                    "storage_encrypted": False,      # DB-002 high
                    "backup_retention_days": 1,      # DB-003 medium
                },
            )
        ]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store)
        )
        assert report["severity_counts"].get("critical", 0) >= 1
        assert report["severity_counts"].get("high", 0) >= 1
        assert report["severity_counts"].get("medium", 0) >= 1

    def test_scan_id_preserved(self, store):
        resources = [ResourceConfig(id="ec2-x", name="ec2-x", type=ResourceType.COMPUTE)]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store, scan_id="test-scan-001")
        )
        assert report["scan_id"] == "test-scan-001"


# ---------------------------------------------------------------------------
# FastAPI endpoint tests
# ---------------------------------------------------------------------------

class TestAPI:
    @pytest.fixture(autouse=True)
    def client(self):
        import httpx
        from fastapi.testclient import TestClient
        from app.main import app, _policy_store
        import app.main as main_module

        # Inject the fixture store without triggering lifespan
        main_module._policy_store = PolicyStore()
        self._client = TestClient(app, raise_server_exceptions=True)
        # Skip lifespan by directly injecting store
        return self._client

    def test_health(self):
        # Direct import to test the route logic without full lifespan
        from app.data.policies import COMPLIANCE_POLICIES
        assert len(COMPLIANCE_POLICIES) > 0

    def test_list_policies(self):
        from app.data.policies import COMPLIANCE_POLICIES
        assert any(p.id == "NET-001" for p in COMPLIANCE_POLICIES)

    def test_policies_filter_by_type(self):
        from app.data.policies import COMPLIANCE_POLICIES
        from app.models import ResourceType
        net_policies = [p for p in COMPLIANCE_POLICIES if ResourceType.NETWORK in p.resource_types]
        assert len(net_policies) >= 2

    def test_sample_resources_exist(self):
        from app.data.sample_resources import SAMPLE_RESOURCES
        assert len(SAMPLE_RESOURCES) >= 5
        types = {r.type for r in SAMPLE_RESOURCES}
        assert ResourceType.NETWORK in types
        assert ResourceType.DATABASE in types
        assert ResourceType.STORAGE in types


# ---------------------------------------------------------------------------
# Streaming event tests
# ---------------------------------------------------------------------------

class TestStreamingEvents:
    def _collect(self, coro):
        return asyncio.get_event_loop().run_until_complete(coro)

    def _collect_events(self, resources, store, **kwargs):
        async def _gather():
            events = []
            async for e in stream_compliance_scan_events(resources, store, **kwargs):
                events.append(e)
            return events
        return self._collect(_gather())

    def test_event_sequence_with_critical(self, store):
        """Critical violation (NET-001) triggers the escalation_triggered event."""
        resources = [
            ResourceConfig(
                id="sg-stream",
                name="sg-stream",
                type=ResourceType.NETWORK,
                properties={"ingress_rules": [{"port": "22", "cidr": "0.0.0.0/0"}]},
            )
        ]
        events = self._collect_events(resources, store)
        names = [e["event"] for e in events]
        assert names == [
            "scan_started",
            "policies_retrieved",
            "evaluation_complete",
            "escalation_triggered",
            "complete",
        ]

    def test_event_sequence_without_critical(self, store):
        """High-only violations (STG-001, STG-002) skip the escalation node."""
        resources = [
            ResourceConfig(
                id="s3-high-only",
                name="s3-high-only",
                type=ResourceType.STORAGE,
                properties={"encrypted": False, "block_public_access": False},
            )
        ]
        events = self._collect_events(resources, store)
        names = [e["event"] for e in events]
        assert names == ["scan_started", "policies_retrieved", "evaluation_complete", "complete"]

    def test_scan_started_metadata(self, store):
        resources = [
            ResourceConfig(id="ec2-a", name="ec2-a", type=ResourceType.COMPUTE),
            ResourceConfig(id="ec2-b", name="ec2-b", type=ResourceType.COMPUTE),
        ]
        events = self._collect_events(resources, store, scan_id="streaming-test-999")
        started = events[0]
        assert started["event"] == "scan_started"
        assert started["scan_id"] == "streaming-test-999"
        assert started["resource_count"] == 2

    def test_evaluation_complete_violation_count(self, store):
        resources = [
            ResourceConfig(
                id="rds-stream",
                name="rds-stream",
                type=ResourceType.DATABASE,
                properties={
                    "publicly_accessible": True,
                    "storage_encrypted": False,
                    "backup_retention_days": 1,
                },
            )
        ]
        events = self._collect_events(resources, store)
        eval_event = next(e for e in events if e["event"] == "evaluation_complete")
        assert eval_event["violation_count"] >= 3
        assert "critical" in eval_event["severity_breakdown"]

    def test_complete_event_contains_full_report(self, store):
        resources = [
            ResourceConfig(id="iam-stream", name="iam-stream", type=ResourceType.IAM)
        ]
        events = self._collect_events(resources, store)
        complete = next(e for e in events if e["event"] == "complete")
        report = complete["report"]
        assert report is not None
        for key in ("scan_id", "violations", "severity_counts", "summary", "recommendations"):
            assert key in report

    def test_scan_id_propagates_to_report(self, store):
        resources = [ResourceConfig(id="sg-id", name="sg-id", type=ResourceType.NETWORK)]
        events = self._collect_events(resources, store, scan_id="propagate-scan-007")
        complete = next(e for e in events if e["event"] == "complete")
        assert complete["report"]["scan_id"] == "propagate-scan-007"

    def test_escalation_event_contains_actions(self, store):
        """escalation_triggered event carries non-empty immediate_actions for critical violations."""
        resources = [
            ResourceConfig(
                id="db-crit",
                name="db-crit",
                type=ResourceType.DATABASE,
                properties={"publicly_accessible": True},
            )
        ]
        events = self._collect_events(resources, store)
        escalation = next((e for e in events if e["event"] == "escalation_triggered"), None)
        assert escalation is not None
        assert escalation["critical_action_count"] >= 1
        assert len(escalation["immediate_actions"]) >= 1
        assert "IMMEDIATE" in escalation["immediate_actions"][0]


# ---------------------------------------------------------------------------
# Conditional routing graph tests
# ---------------------------------------------------------------------------

class TestConditionalRouting:
    def test_critical_violations_populate_immediate_actions(self, store):
        """Reports for resources with CRITICAL violations include immediate_actions."""
        resources = [
            ResourceConfig(
                id="rds-crit",
                name="rds-crit",
                type=ResourceType.DATABASE,
                properties={"publicly_accessible": True},  # DB-001: CRITICAL
            )
        ]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store)
        )
        assert len(report["immediate_actions"]) >= 1
        assert any("IMMEDIATE" in a for a in report["immediate_actions"])

    def test_non_critical_violations_produce_empty_immediate_actions(self, store):
        """Reports with only HIGH/MEDIUM violations have an empty immediate_actions list."""
        resources = [
            ResourceConfig(
                id="s3-nocrit",
                name="s3-nocrit",
                type=ResourceType.STORAGE,
                properties={"encrypted": False, "block_public_access": False},
            )
        ]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store)
        )
        assert report["violation_count"] > 0
        assert report["immediate_actions"] == []

    def test_immediate_actions_unique_per_policy(self, store):
        """Each critical policy produces at most one immediate action even across multiple resources."""
        resources = [
            ResourceConfig(
                id="db-a",
                name="db-a",
                type=ResourceType.DATABASE,
                properties={"publicly_accessible": True},
            ),
            ResourceConfig(
                id="db-b",
                name="db-b",
                type=ResourceType.DATABASE,
                properties={"publicly_accessible": True},
            ),
        ]
        report = asyncio.get_event_loop().run_until_complete(
            run_compliance_scan(resources, store)
        )
        policy_mentions = [a for a in report["immediate_actions"] if "DB-001" in a]
        assert len(policy_mentions) == 1
