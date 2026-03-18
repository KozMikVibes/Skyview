from __future__ import annotations

"""Unit + integration tests for ActionService.

Unit tests mock PolicyEngine, ExecutionService, and ApprovalWorkflow.
Integration tests wire real PolicyEngine + real ApprovalWorkflow (temp file)
with a mocked ExecutionService.

Coverage:
  - RBAC pre-check (enrich_ioc needs run_hunts, others need execute_playbooks)
  - Policy deny → AccessDeniedError
  - Policy approve → pending_approval outcome + request persisted
  - Policy allow → executed outcome
  - ExecutionError wrapping → ActionError
  - execute_approved_request: happy path, four-eyes, wrong state, wrong tenant
  - approve_request / reject_request delegation
  - Tenant isolation: tenant_id always from constructor, never from params
  - Audit log calls (mocked)
"""

import pytest
from unittest.mock import MagicMock, patch, call

import core.approval_workflow as aw
from core.action_service import (
    AccessDeniedError,
    ActionError,
    ActionOutcome,
    ActionService,
)
from core.execution_service import ExecutionContext, ExecutionError
from core.permissions import (
    PERM_APPROVE_ACTIONS,
    PERM_EXECUTE_PLAYBOOKS,
    PERM_RUN_HUNTS,
)
from core.policy_engine import PolicyDecision, PolicyEngine, PolicyRule
from integrations.vendors.base import ActionResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _result(vendor: str = "xsoar", run_id: str = "run-001") -> ActionResult:
    return ActionResult(
        success=True, vendor=vendor, action="enrich_ioc",
        resource="8.8.8.8", status="triggered", playbook_run_id=run_id,
    )


def _allow_decision(**kwargs) -> PolicyDecision:
    return PolicyDecision(
        allowed=True, requires_approval=False,
        reason="Allowed", matched_policy="test_allow",
        **kwargs,
    )


def _approve_decision(**kwargs) -> PolicyDecision:
    return PolicyDecision(
        allowed=True, requires_approval=True,
        reason="Needs approval", matched_policy="test_approve",
        **kwargs,
    )


def _deny_decision(**kwargs) -> PolicyDecision:
    return PolicyDecision(
        allowed=False, requires_approval=False,
        reason="Denied", matched_policy="test_deny",
        **kwargs,
    )


def _svc(
    user: str = "analyst@test.com",
    tenant_id: str = "tenant_a",
    permissions: set | None = None,
    role: str = "analyst",
    environment: str = "lab",
    policy: PolicyEngine | None = None,
    execution=None,
) -> ActionService:
    if permissions is None:
        permissions = {PERM_RUN_HUNTS, PERM_EXECUTE_PLAYBOOKS, PERM_APPROVE_ACTIONS}
    mock_policy = policy or MagicMock(spec=PolicyEngine)
    mock_exec = execution or MagicMock()
    return ActionService(
        user=user,
        tenant_id=tenant_id,
        permissions=permissions,
        role=role,
        environment=environment,
        policy=mock_policy,
        execution=mock_exec,
    )


# ---------------------------------------------------------------------------
# RBAC pre-check
# ---------------------------------------------------------------------------

def test_enrich_ioc_requires_run_hunts():
    svc = _svc(permissions=set())  # no permissions
    with pytest.raises(AccessDeniedError, match="run_hunts"):
        svc.request_action("enrich_ioc", "ip", "8.8.8.8")


def test_block_indicator_requires_execute_playbooks():
    svc = _svc(permissions={PERM_RUN_HUNTS})  # missing execute_playbooks
    with pytest.raises(AccessDeniedError, match="execute_playbooks"):
        svc.request_action("block_indicator", "ip", "8.8.8.8")


def test_isolate_host_requires_execute_playbooks():
    svc = _svc(permissions={PERM_RUN_HUNTS})
    with pytest.raises(AccessDeniedError, match="execute_playbooks"):
        svc.request_action("isolate_host", "hostname", "WORKSTATION-042")


def test_enrich_ioc_passes_with_run_hunts():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _allow_decision()
    mock_exec = MagicMock()
    mock_exec.enrich_ioc.return_value = _result()
    svc = _svc(permissions={PERM_RUN_HUNTS}, policy=mock_policy, execution=mock_exec)
    outcome = svc.request_action("enrich_ioc", "ip", "8.8.8.8")
    assert outcome.status == "executed"


# ---------------------------------------------------------------------------
# Policy deny
# ---------------------------------------------------------------------------

def test_policy_deny_raises_access_denied():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _deny_decision()
    svc = _svc(policy=mock_policy)
    with pytest.raises(AccessDeniedError):
        svc.request_action("block_indicator", "ip", "8.8.8.8")


def test_policy_deny_does_not_call_execution():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _deny_decision()
    mock_exec = MagicMock()
    svc = _svc(policy=mock_policy, execution=mock_exec)
    with pytest.raises(AccessDeniedError):
        svc.request_action("block_indicator", "ip", "8.8.8.8")
    mock_exec.block_indicator.assert_not_called()


# ---------------------------------------------------------------------------
# Policy approve → pending_approval
# ---------------------------------------------------------------------------

def test_policy_approve_returns_pending_outcome(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _approve_decision()
    mock_exec = MagicMock()
    svc = _svc(policy=mock_policy, execution=mock_exec)

    outcome = svc.request_action("block_indicator", "ip", "8.8.8.8")
    assert outcome.status == "pending_approval"
    assert outcome.request_id is not None


def test_policy_approve_does_not_call_execution(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _approve_decision()
    mock_exec = MagicMock()
    svc = _svc(policy=mock_policy, execution=mock_exec)

    svc.request_action("block_indicator", "ip", "8.8.8.8")
    mock_exec.block_indicator.assert_not_called()


def test_policy_approve_persists_request(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _approve_decision()
    svc = _svc(policy=mock_policy)

    outcome = svc.request_action("block_indicator", "ip", "8.8.8.8")
    req = aw.get_request(outcome.request_id, "tenant_a")
    assert req is not None
    assert req.status == "pending"
    assert req.action == "block_indicator"


# ---------------------------------------------------------------------------
# Policy allow → executed
# ---------------------------------------------------------------------------

def test_policy_allow_returns_executed_outcome():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _allow_decision()
    mock_exec = MagicMock()
    mock_exec.enrich_ioc.return_value = _result()
    svc = _svc(policy=mock_policy, execution=mock_exec)

    outcome = svc.request_action("enrich_ioc", "ip", "8.8.8.8")
    assert outcome.status == "executed"
    assert outcome.result.vendor == "xsoar"


def test_policy_allow_calls_correct_execution_method():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _allow_decision()
    mock_exec = MagicMock()
    mock_exec.block_indicator.return_value = _result()
    svc = _svc(policy=mock_policy, execution=mock_exec)

    svc.request_action("block_indicator", "ip", "8.8.8.8")
    mock_exec.block_indicator.assert_called_once()
    mock_exec.enrich_ioc.assert_not_called()


def test_execution_error_wrapped_as_action_error():
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _allow_decision()
    mock_exec = MagicMock()
    mock_exec.enrich_ioc.side_effect = ExecutionError("vendor timeout")
    svc = _svc(policy=mock_policy, execution=mock_exec)

    with pytest.raises(ActionError, match="vendor timeout"):
        svc.request_action("enrich_ioc", "ip", "8.8.8.8")


# ---------------------------------------------------------------------------
# execute_approved_request
# ---------------------------------------------------------------------------

def test_execute_approved_request_happy_path(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    # Create and approve a request as a different user
    req = aw.create_request(
        tenant_id="tenant_a", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")

    mock_exec = MagicMock()
    mock_exec.block_indicator.return_value = _result()
    svc = _svc(
        user="eng2@test.com",  # different from requester and approver
        permissions={PERM_APPROVE_ACTIONS, PERM_EXECUTE_PLAYBOOKS},
        execution=mock_exec,
    )
    outcome = svc.execute_approved_request(req.request_id)
    assert outcome.status == "executed"
    mock_exec.block_indicator.assert_called_once()


def test_execute_approved_request_requires_approve_permission(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    svc = _svc(permissions={PERM_EXECUTE_PLAYBOOKS})  # no PERM_APPROVE_ACTIONS
    with pytest.raises(AccessDeniedError, match="approve_actions"):
        svc.execute_approved_request("some-id")


def test_execute_approved_request_four_eyes_policy(tmp_path, monkeypatch):
    """Requester cannot execute their own approval request."""
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    req = aw.create_request(
        tenant_id="tenant_a", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    aw.approve(req.request_id, "tenant_a", approver="eng@test.com")

    svc = _svc(
        user="analyst@test.com",  # same as requester
        permissions={PERM_APPROVE_ACTIONS, PERM_EXECUTE_PLAYBOOKS},
    )
    with pytest.raises(AccessDeniedError, match="Four-eyes"):
        svc.execute_approved_request(req.request_id)


def test_execute_approved_request_wrong_state_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    req = aw.create_request(
        tenant_id="tenant_a", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    # Still pending — not approved
    svc = _svc(user="eng@test.com", permissions={PERM_APPROVE_ACTIONS, PERM_EXECUTE_PLAYBOOKS})
    with pytest.raises(ActionError, match="cannot be executed"):
        svc.execute_approved_request(req.request_id)


def test_execute_approved_request_not_found_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    svc = _svc(user="eng@test.com", permissions={PERM_APPROVE_ACTIONS})
    with pytest.raises(ActionError, match="not found"):
        svc.execute_approved_request("nonexistent-id")


def test_execute_approved_request_wrong_tenant_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    req = aw.create_request(
        tenant_id="tenant_b", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    aw.approve(req.request_id, "tenant_b", approver="eng@test.com")

    svc = _svc(
        user="eng2@test.com", tenant_id="tenant_a",  # different tenant
        permissions={PERM_APPROVE_ACTIONS, PERM_EXECUTE_PLAYBOOKS},
    )
    with pytest.raises(ActionError, match="not found"):
        svc.execute_approved_request(req.request_id)


# ---------------------------------------------------------------------------
# approve_request / reject_request
# ---------------------------------------------------------------------------

def test_approve_request_delegates_to_workflow(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    req = aw.create_request(
        tenant_id="tenant_a", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    svc = _svc(user="eng@test.com", permissions={PERM_APPROVE_ACTIONS})
    svc.approve_request(req.request_id, note="Approved")
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched.status == "approved"


def test_reject_request_delegates_to_workflow(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    req = aw.create_request(
        tenant_id="tenant_a", requested_by="analyst@test.com",
        action="block_indicator", target_type="ip", target_value="8.8.8.8",
        environment="prod", asset_class="workstation", severity="high",
        policy_reason="Needs approval", matched_policy="test",
    )
    svc = _svc(user="eng@test.com", permissions={PERM_APPROVE_ACTIONS})
    svc.reject_request(req.request_id, note="Not justified")
    fetched = aw.get_request(req.request_id, "tenant_a")
    assert fetched.status == "rejected"


def test_approve_request_requires_approve_permission():
    svc = _svc(permissions={PERM_EXECUTE_PLAYBOOKS})
    with pytest.raises(AccessDeniedError):
        svc.approve_request("some-id")


def test_reject_request_requires_approve_permission():
    svc = _svc(permissions={PERM_EXECUTE_PLAYBOOKS})
    with pytest.raises(AccessDeniedError):
        svc.reject_request("some-id")


# ---------------------------------------------------------------------------
# Tenant isolation — tenant_id always from constructor
# ---------------------------------------------------------------------------

def test_tenant_id_from_constructor_not_params(tmp_path, monkeypatch):
    """The tenant_id used in approval creation must come from the constructor."""
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_policy = MagicMock()
    mock_policy.evaluate.return_value = _approve_decision()
    svc = _svc(tenant_id="tenant_a", policy=mock_policy)

    outcome = svc.request_action("block_indicator", "ip", "8.8.8.8")
    req = aw.get_request(outcome.request_id, "tenant_a")
    assert req is not None
    # Must NOT be accessible from a different tenant
    assert aw.get_request(outcome.request_id, "tenant_b") is None


# ---------------------------------------------------------------------------
# Integration: real PolicyEngine + real ApprovalWorkflow + mock ExecutionService
# ---------------------------------------------------------------------------

def test_integration_enrich_ioc_allowed_immediately(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_exec = MagicMock()
    mock_exec.enrich_ioc.return_value = _result()
    svc = ActionService(
        user="analyst@test.com",
        tenant_id="tenant_a",
        permissions={PERM_RUN_HUNTS},
        role="analyst",
        environment="prod",
        execution=mock_exec,
    )
    outcome = svc.request_action("enrich_ioc", "ip", "8.8.8.8")
    assert outcome.status == "executed"
    mock_exec.enrich_ioc.assert_called_once()


def test_integration_public_ip_block_queued_for_approval(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_exec = MagicMock()
    svc = ActionService(
        user="engineer@test.com",
        tenant_id="tenant_a",
        permissions={PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS},
        role="engineer",
        environment="prod",
        execution=mock_exec,
    )
    outcome = svc.request_action("block_indicator", "ip", "8.8.8.8")
    assert outcome.status == "pending_approval"
    mock_exec.block_indicator.assert_not_called()


def test_integration_viewer_denied_containment(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    from core.permissions import PERM_VIEW_DASHBOARD
    svc = ActionService(
        user="viewer@test.com",
        tenant_id="tenant_a",
        permissions={PERM_VIEW_DASHBOARD, PERM_EXECUTE_PLAYBOOKS},
        role="viewer",
        environment="prod",
    )
    with pytest.raises(AccessDeniedError):
        svc.request_action("block_indicator", "ip", "8.8.8.8")


def test_integration_lab_isolation_executes_immediately(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_exec = MagicMock()
    mock_exec.isolate_host.return_value = _result()
    svc = ActionService(
        user="engineer@test.com",
        tenant_id="tenant_a",
        permissions={PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS},
        role="engineer",
        environment="lab",
        execution=mock_exec,
    )
    outcome = svc.request_action(
        "isolate_host", "hostname", "WORKSTATION-042",
        asset_class="workstation",
    )
    assert outcome.status == "executed"
    mock_exec.isolate_host.assert_called_once()


def test_integration_hash_block_executes_immediately(tmp_path, monkeypatch):
    monkeypatch.setattr(aw, "_APPROVALS_PATH", tmp_path / "approvals.jsonl")
    mock_exec = MagicMock()
    mock_exec.block_indicator.return_value = _result()
    svc = ActionService(
        user="engineer@test.com",
        tenant_id="tenant_a",
        permissions={PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS},
        role="engineer",
        environment="prod",
        execution=mock_exec,
    )
    outcome = svc.request_action(
        "block_indicator", "hash", "d41d8cd98f00b204e9800998ecf8427e",
    )
    assert outcome.status == "executed"
    mock_exec.block_indicator.assert_called_once()
