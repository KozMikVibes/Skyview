from __future__ import annotations

"""Regression tests for the three critical bugs fixed in Round 2 remediation.

Bug 1 — XSOARAdapter imported non-existent `ActionRequest` from base.py.
         The adapter now uses IOCRequest / HostIsolationRequest correctly.

Bug 2 — page_guard.py called get_tenant_context() without the required `email`
         argument on the cold-start recovery path, causing a TypeError crash.

Bug 3 — ActionService._dispatch_execution used unvalidated getattr(execution, action),
         so an unknown action string raised AttributeError instead of ActionError.
"""

import pytest
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# Bug 1: XSOARAdapter uses correct request types from base.py
# ---------------------------------------------------------------------------

def test_xsoar_adapter_imports_do_not_raise():
    """Importing XSOARAdapter must not raise ImportError (ActionRequest no longer referenced)."""
    from integrations.vendors.xsoar import XSOARAdapter  # noqa: F401


def test_xsoar_adapter_enrich_ioc_accepts_ioc_request():
    """enrich_ioc must accept IOCRequest, not a non-existent ActionRequest."""
    from integrations.vendors.base import IOCRequest
    from integrations.vendors.xsoar import XSOARAdapter

    adapter = XSOARAdapter.__new__(XSOARAdapter)
    mock_client = MagicMock()
    mock_client.trigger_playbook.return_value = "run-001"
    adapter._client = mock_client

    request = IOCRequest(
        ioc_value="8.8.8.8",
        ioc_type="ip",
        tenant_id="tenant_test",
        requested_by="analyst@test.com",
    )
    result = adapter.enrich_ioc(request)
    assert result.vendor == "xsoar"
    assert result.status == "triggered"
    assert result.playbook_run_id == "run-001"
    mock_client.trigger_playbook.assert_called_once()
    call_kwargs = mock_client.trigger_playbook.call_args
    assert call_kwargs.kwargs["playbook_name"] == "PB - IOC Enrichment"


def test_xsoar_adapter_block_indicator_accepts_ioc_request():
    """block_indicator must accept IOCRequest."""
    from integrations.vendors.base import IOCRequest
    from integrations.vendors.xsoar import XSOARAdapter

    adapter = XSOARAdapter.__new__(XSOARAdapter)
    mock_client = MagicMock()
    mock_client.trigger_playbook.return_value = "run-002"
    adapter._client = mock_client

    request = IOCRequest(
        ioc_value="evil.example.com",
        ioc_type="domain",
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
    )
    result = adapter.block_indicator(request)
    assert result.vendor == "xsoar"
    call_kwargs = mock_client.trigger_playbook.call_args
    assert call_kwargs.kwargs["playbook_name"] == "PB - Block Indicator"


def test_xsoar_adapter_isolate_host_accepts_host_isolation_request():
    """isolate_host must accept HostIsolationRequest."""
    from integrations.vendors.base import HostIsolationRequest
    from integrations.vendors.xsoar import XSOARAdapter

    adapter = XSOARAdapter.__new__(XSOARAdapter)
    mock_client = MagicMock()
    mock_client.trigger_playbook.return_value = "run-003"
    adapter._client = mock_client

    request = HostIsolationRequest(
        hostname="WORKSTATION-042",
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
        reason="Suspected compromise",
        asset_class="workstation",
    )
    result = adapter.isolate_host(request)
    assert result.vendor == "xsoar"
    call_kwargs = mock_client.trigger_playbook.call_args
    assert call_kwargs.kwargs["playbook_name"] == "PB - Isolate Host"
    assert call_kwargs.kwargs["inputs"]["target_value"] == "WORKSTATION-042"


def test_xsoar_adapter_wraps_exception_as_vendor_error():
    """Adapter must wrap client exceptions as VendorError, not let them propagate raw."""
    from integrations.vendors.base import IOCRequest, VendorError
    from integrations.vendors.xsoar import XSOARAdapter

    adapter = XSOARAdapter.__new__(XSOARAdapter)
    mock_client = MagicMock()
    mock_client.trigger_playbook.side_effect = RuntimeError("connection refused")
    adapter._client = mock_client

    request = IOCRequest(
        ioc_value="1.2.3.4",
        ioc_type="ip",
        tenant_id="tenant_test",
        requested_by="analyst@test.com",
    )
    with pytest.raises(VendorError):
        adapter.enrich_ioc(request)


# ---------------------------------------------------------------------------
# Bug 2: page_guard cold-start path handles get_tenant_context() correctly
# ---------------------------------------------------------------------------

def test_page_guard_cold_start_passes_email_to_get_tenant_context():
    """On cold start, enforce_page_auth must call get_tenant_context(email), not get_tenant_context()."""
    import app.utils.page_guard as page_guard

    user_ctx_mock = {"email": "analyst@test.com", "name": "Analyst", "role": "analyst", "permissions": set()}
    tenant_ctx_mock = {"tenant_id": "tenant_a", "tier": "2", "environment": "prod"}

    st_mock = MagicMock()
    st_mock.session_state = {}  # cold start — no identity keys

    auth_rbac_mock = MagicMock()
    auth_rbac_mock.require_login.return_value = True
    auth_rbac_mock.get_user_context.return_value = user_ctx_mock

    tenant_ctx_module_mock = MagicMock()
    tenant_ctx_module_mock.get_tenant_context.return_value = tenant_ctx_mock

    with (
        patch.object(page_guard, "st", st_mock),
        patch.object(page_guard, "require_login", auth_rbac_mock.require_login),
        patch.object(page_guard, "get_user_context", auth_rbac_mock.get_user_context),
        patch.object(page_guard, "get_tenant_context", tenant_ctx_module_mock.get_tenant_context),
    ):
        page_guard.enforce_page_auth()

    # get_tenant_context must have been called with the email from user_ctx
    tenant_ctx_module_mock.get_tenant_context.assert_called_once_with("analyst@test.com")


# ---------------------------------------------------------------------------
# Bug 3: ActionService._dispatch_execution rejects unknown action names
# ---------------------------------------------------------------------------

def _make_action_service(**kwargs):
    from core.action_service import ActionService
    from core.permissions import PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS

    defaults = dict(
        user="engineer@test.com",
        tenant_id="tenant_test",
        permissions={PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS},
        role="engineer",
        environment="lab",
    )
    defaults.update(kwargs)
    return ActionService(**defaults)


def test_dispatch_unknown_action_raises_action_error():
    """An unknown action string must raise ActionError, not AttributeError."""
    from core.action_service import ActionError
    from core.execution_service import ExecutionContext

    svc = _make_action_service()
    ctx = ExecutionContext(
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
        action="delete_everything",
        target_type="hostname",
        target_value="WORKSTATION-042",
    )

    with pytest.raises(ActionError, match="Unknown action"):
        svc._dispatch_execution("delete_everything", ctx, {})


def test_dispatch_valid_actions_do_not_raise_on_validation():
    """Valid action names must pass the allowlist check (execution may still fail)."""
    from core.action_service import ActionError
    from core.execution_service import ExecutionContext, ExecutionError

    mock_execution = MagicMock()
    mock_execution.enrich_ioc.side_effect = ExecutionError("vendor down")

    svc = _make_action_service(execution=mock_execution)
    ctx = ExecutionContext(
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
        action="enrich_ioc",
        target_type="ip",
        target_value="8.8.8.8",
    )

    # Should raise ActionError (from ExecutionError), NOT ActionError("Unknown action")
    with pytest.raises(ActionError) as exc_info:
        svc._dispatch_execution("enrich_ioc", ctx, {})

    assert "Unknown action" not in str(exc_info.value)
    assert "vendor down" in str(exc_info.value)


@pytest.mark.parametrize("action", ["enrich_ioc", "block_indicator", "isolate_host"])
def test_all_valid_actions_pass_allowlist(action: str):
    """All three valid action names must not be rejected by the allowlist."""
    from core.action_service import ActionError
    from core.execution_service import ExecutionContext, ExecutionError

    mock_execution = MagicMock()
    getattr(mock_execution, action).side_effect = ExecutionError("simulated failure")

    svc = _make_action_service(execution=mock_execution)
    ctx = ExecutionContext(
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
        action=action,
        target_type="ip",
        target_value="1.2.3.4",
    )

    with pytest.raises(ActionError) as exc_info:
        svc._dispatch_execution(action, ctx, {})

    assert "Unknown action" not in str(exc_info.value)


def test_dispatch_injection_attempt_raises_action_error():
    """Strings that look like attribute injection must be rejected."""
    from core.action_service import ActionError
    from core.execution_service import ExecutionContext

    svc = _make_action_service()
    ctx = ExecutionContext(
        tenant_id="tenant_test",
        requested_by="engineer@test.com",
        action="__class__",
        target_type="ip",
        target_value="1.2.3.4",
    )

    with pytest.raises(ActionError, match="Unknown action"):
        svc._dispatch_execution("__class__", ctx, {})
