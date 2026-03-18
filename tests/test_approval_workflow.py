from __future__ import annotations

"""Unit tests for ApprovalWorkflow — state machine, tenant isolation, expiry.

Coverage:
  - create_request persists and returns ApprovalRequest
  - list_requests filters by tenant and status
  - get_request returns None for wrong tenant (isolation)
  - approve: pending → approved
  - reject: pending → rejected
  - mark_executed: approved → executed
  - double-approve raises ValueError
  - approve already-rejected raises ValueError
  - expire_stale_requests marks old pending requests as expired
  - ApprovalRequest.is_expired() logic
  - from_dict / to_dict round-trip
"""

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

import core.approval_workflow as aw
from core.approval_workflow import ApprovalRequest


# ---------------------------------------------------------------------------
# Fixtures — redirect storage to a temp file per test
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def tmp_approvals(tmp_path, monkeypatch):
    """Redirect all approval I/O to a temp file for test isolation."""
    approvals_file = tmp_path / "approvals.jsonl"
    monkeypatch.setattr(aw, "_APPROVALS_PATH", approvals_file)
    yield approvals_file


def _create(tenant_id: str = "tenant_a", action: str = "block_indicator", **kwargs) -> ApprovalRequest:
    return aw.create_request(
        tenant_id=tenant_id,
        requested_by=kwargs.get("requested_by", "analyst@test.com"),
        action=action,
        target_type=kwargs.get("target_type", "ip"),
        target_value=kwargs.get("target_value", "8.8.8.8"),
        environment=kwargs.get("environment", "prod"),
        asset_class=kwargs.get("asset_class", "workstation"),
        severity=kwargs.get("severity", "high"),
        policy_reason="Requires approval",
        matched_policy="public_ip_block_requires_approval",
        metadata=kwargs.get("metadata"),
    )


# ---------------------------------------------------------------------------
# create_request
# ---------------------------------------------------------------------------

def test_create_request_returns_approval_request():
    req = _create()
    assert isinstance(req, ApprovalRequest)
    assert req.status == "pending"
    assert req.request_id


def test_create_request_persists_to_file(tmp_approvals):
    req = _create()
    lines = tmp_approvals.read_text().strip().split("\n")
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["request_id"] == req.request_id
    assert record["status"] == "pending"


def test_create_request_generates_unique_ids():
    r1 = _create()
    r2 = _create()
    assert r1.request_id != r2.request_id


def test_create_request_stores_metadata():
    req = _create(metadata={"extra": "context"})
    assert req.metadata == {"extra": "context"}


# ---------------------------------------------------------------------------
# list_requests
# ---------------------------------------------------------------------------

def test_list_requests_returns_only_own_tenant():
    _create(tenant_id="tenant_a")
    _create(tenant_id="tenant_b")
    results = aw.list_requests("tenant_a")
    assert all(r.tenant_id == "tenant_a" for r in results)
    assert len(results) == 1


def test_list_requests_status_filter():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="engineer@test.com")
    pending = aw.list_requests("tenant_a", status_filter="pending")
    approved = aw.list_requests("tenant_a", status_filter="approved")
    assert len(pending) == 0
    assert len(approved) == 1


def test_list_requests_empty_when_no_requests():
    results = aw.list_requests("tenant_a")
    assert results == []


def test_list_requests_pending_sorted_first():
    r1 = _create()
    r2 = _create()
    aw.approve(r1.request_id, "tenant_a", approver="eng@test.com")
    results = aw.list_requests("tenant_a")
    # pending should come before approved
    statuses = [r.status for r in results]
    assert statuses.index("pending") < statuses.index("approved")


# ---------------------------------------------------------------------------
# get_request
# ---------------------------------------------------------------------------

def test_get_request_returns_request():
    req = _create()
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched is not None
    assert fetched.request_id == req.request_id


def test_get_request_returns_none_for_wrong_tenant():
    req = _create(tenant_id="tenant_a")
    result = aw.get_request(req.request_id, "tenant_b")
    assert result is None


def test_get_request_returns_none_for_unknown_id():
    result = aw.get_request(str(uuid.uuid4()), "tenant_a")
    assert result is None


# ---------------------------------------------------------------------------
# approve
# ---------------------------------------------------------------------------

def test_approve_transitions_to_approved():
    req = _create()
    approved = aw.approve(req.request_id, "tenant_a", approver="eng@test.com", note="LGTM")
    assert approved.status == "approved"
    assert approved.resolved_by == "eng@test.com"
    assert approved.resolution_note == "LGTM"
    assert approved.resolved_at is not None


def test_approve_persists_state():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched.status == "approved"


def test_approve_wrong_tenant_raises():
    req = _create(tenant_id="tenant_a")
    with pytest.raises(ValueError, match="not found"):
        aw.approve(req.request_id, "tenant_b", approver="eng@test.com")


def test_double_approve_raises():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")
    with pytest.raises(ValueError, match="already"):
        aw.approve(req.request_id, "tenant_a", approver="eng2@test.com")


# ---------------------------------------------------------------------------
# reject
# ---------------------------------------------------------------------------

def test_reject_transitions_to_rejected():
    req = _create()
    rejected = aw.reject(req.request_id, "tenant_a", approver="eng@test.com", note="Not justified")
    assert rejected.status == "rejected"
    assert rejected.resolved_by == "eng@test.com"


def test_reject_persists_state():
    req = _create()
    aw.reject(req.request_id, "tenant_a", approver="eng@test.com")
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched.status == "rejected"


def test_reject_already_approved_raises():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")
    with pytest.raises(ValueError, match="already"):
        aw.reject(req.request_id, "tenant_a", approver="eng2@test.com")


def test_reject_wrong_tenant_raises():
    req = _create(tenant_id="tenant_a")
    with pytest.raises(ValueError, match="not found"):
        aw.reject(req.request_id, "tenant_b", approver="eng@test.com")


# ---------------------------------------------------------------------------
# mark_executed
# ---------------------------------------------------------------------------

def test_mark_executed_transitions_approved_to_executed():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")
    executed = aw.mark_executed(req.request_id, "tenant_a")
    assert executed.status == "executed"


def test_mark_executed_on_pending_raises():
    req = _create()
    with pytest.raises(ValueError, match="must be approved"):
        aw.mark_executed(req.request_id, "tenant_a")


def test_mark_executed_on_rejected_raises():
    req = _create()
    aw.reject(req.request_id, "tenant_a", approver="eng@test.com")
    with pytest.raises(ValueError, match="must be approved"):
        aw.mark_executed(req.request_id, "tenant_a")


# ---------------------------------------------------------------------------
# expire_stale_requests
# ---------------------------------------------------------------------------

def test_expire_stale_requests_expires_old_pending():
    req = _create()
    # Backdate created_at to 25 hours ago
    old_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    req.created_at = old_time
    aw._append(req.to_dict())

    count = aw.expire_stale_requests("tenant_a", ttl_hours=24)
    assert count == 1
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched.status == "expired"


def test_expire_stale_requests_does_not_expire_recent():
    _create()
    count = aw.expire_stale_requests("tenant_a", ttl_hours=24)
    assert count == 0


def test_expire_stale_requests_does_not_expire_approved():
    req = _create()
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")
    # Backdate
    old_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    req.created_at = old_time
    req.status = "approved"
    aw._append(req.to_dict())

    count = aw.expire_stale_requests("tenant_a", ttl_hours=24)
    assert count == 0


def test_expire_stale_requests_only_affects_own_tenant():
    req_a = _create(tenant_id="tenant_a")
    req_b = _create(tenant_id="tenant_b")
    for req in [req_a, req_b]:
        old_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        req.created_at = old_time
        aw._append(req.to_dict())

    count = aw.expire_stale_requests("tenant_a", ttl_hours=24)
    assert count == 1
    assert aw.get_request(req_b.request_id, "tenant_b").status == "pending"


# ---------------------------------------------------------------------------
# ApprovalRequest.is_expired()
# ---------------------------------------------------------------------------

def test_is_expired_returns_true_for_old_request():
    req = _create()
    req.created_at = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    assert req.is_expired(ttl_hours=24) is True


def test_is_expired_returns_false_for_recent_request():
    req = _create()
    assert req.is_expired(ttl_hours=24) is False


def test_is_expired_handles_malformed_timestamp():
    req = _create()
    req.created_at = "not-a-date"
    assert req.is_expired() is False


# ---------------------------------------------------------------------------
# to_dict / from_dict round-trip
# ---------------------------------------------------------------------------

def test_round_trip_serialization():
    req = _create(metadata={"key": "value"})
    d = req.to_dict()
    restored = ApprovalRequest.from_dict(d)
    assert restored.request_id == req.request_id
    assert restored.tenant_id == req.tenant_id
    assert restored.action == req.action
    assert restored.metadata == {"key": "value"}
    assert restored.status == "pending"
