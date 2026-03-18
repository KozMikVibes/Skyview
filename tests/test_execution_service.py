from __future__ import annotations

"""Unit tests for ExecutionService and VendorRouter.

Coverage:
  - VendorRouter: per-action override, tenant default, fallback
  - ExecutionService: vendor resolution, adapter dispatch, VendorError wrapping
  - ExecutionService: unknown vendor raises ExecutionError
  - All three action methods: enrich_ioc, block_indicator, isolate_host
  - vendor_override from ExecutionContext takes precedence over router
"""

import pytest
from unittest.mock import MagicMock, patch

from core.execution_service import ExecutionContext, ExecutionError, ExecutionService
from core.vendor_router import VendorResolution, VendorRouter
from integrations.vendors.base import (
    ActionResult,
    HostIsolationRequest,
    IOCRequest,
    VendorError,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ctx(
    action: str = "enrich_ioc",
    target_type: str = "ip",
    target_value: str = "8.8.8.8",
    vendor_override: str | None = None,
    environment: str = "lab",
    asset_class: str = "workstation",
) -> ExecutionContext:
    return ExecutionContext(
        tenant_id="tenant_a",
        requested_by="analyst@test.com",
        action=action,
        target_type=target_type,
        target_value=target_value,
        environment=environment,
        asset_class=asset_class,
        reason="test",
        vendor_override=vendor_override,
    )


def _ok_result(vendor: str = "xsoar") -> ActionResult:
    return ActionResult(
        success=True, vendor=vendor, action="enrich_ioc",
        resource="8.8.8.8", status="triggered", playbook_run_id="run-001",
    )


def _mock_adapter(result: ActionResult | None = None, error: Exception | None = None):
    adapter = MagicMock()
    if error:
        adapter.enrich_ioc.side_effect = error
        adapter.block_indicator.side_effect = error
        adapter.isolate_host.side_effect = error
    else:
        r = result or _ok_result()
        adapter.enrich_ioc.return_value = r
        adapter.block_indicator.return_value = r
        adapter.isolate_host.return_value = r
    return adapter


# ---------------------------------------------------------------------------
# VendorRouter
# ---------------------------------------------------------------------------

def test_router_per_action_override():
    config = {
        "tenant_vendors": {"tenant_a": "xsoar"},
        "tenant_vendor_overrides": {"tenant_a:isolate_host": "crowdstrike"},
    }
    router = VendorRouter(config=config)
    resolution = router.resolve("tenant_a", "isolate_host")
    assert resolution.vendor_key == "crowdstrike"
    assert resolution.source == "per_action_override"


def test_router_tenant_default():
    config = {"tenant_vendors": {"tenant_a": "cortex_xdr"}, "tenant_vendor_overrides": {}}
    router = VendorRouter(config=config)
    resolution = router.resolve("tenant_a", "enrich_ioc")
    assert resolution.vendor_key == "cortex_xdr"
    assert resolution.source == "tenant_default"


def test_router_fallback_when_no_mapping():
    router = VendorRouter(config={})
    resolution = router.resolve("unknown_tenant", "enrich_ioc")
    assert resolution.vendor_key == "xsoar"
    assert resolution.source == "fallback"


def test_router_per_action_override_takes_precedence_over_tenant_default():
    config = {
        "tenant_vendors": {"tenant_a": "xsoar"},
        "tenant_vendor_overrides": {"tenant_a:enrich_ioc": "crowdstrike"},
    }
    router = VendorRouter(config=config)
    resolution = router.resolve("tenant_a", "enrich_ioc")
    assert resolution.vendor_key == "crowdstrike"


def test_router_different_tenants_isolated():
    config = {
        "tenant_vendors": {"tenant_a": "xsoar", "tenant_b": "crowdstrike"},
        "tenant_vendor_overrides": {},
    }
    router = VendorRouter(config=config)
    assert router.resolve("tenant_a", "enrich_ioc").vendor_key == "xsoar"
    assert router.resolve("tenant_b", "enrich_ioc").vendor_key == "crowdstrike"


# ---------------------------------------------------------------------------
# ExecutionService — vendor_override from context
# ---------------------------------------------------------------------------

def test_vendor_override_bypasses_router():
    mock_router = MagicMock()
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        ctx = _ctx(vendor_override="crowdstrike")
        svc.enrich_ioc(ctx)

    mock_router.resolve.assert_not_called()


def test_no_vendor_override_uses_router():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="enrich_ioc", source="tenant_default"
    )
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        svc.enrich_ioc(_ctx())

    mock_router.resolve.assert_called_once_with("tenant_a", "enrich_ioc")


# ---------------------------------------------------------------------------
# ExecutionService — enrich_ioc
# ---------------------------------------------------------------------------

def test_enrich_ioc_returns_action_result():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="enrich_ioc", source="fallback"
    )
    mock_adapter = _mock_adapter(_ok_result("xsoar"))
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        result = svc.enrich_ioc(_ctx())

    assert result.vendor == "xsoar"
    assert result.success is True


def test_enrich_ioc_passes_correct_ioc_request():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="enrich_ioc", source="fallback"
    )
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        svc.enrich_ioc(_ctx(target_value="evil.example.com", target_type="domain"))

    call_args = mock_adapter.enrich_ioc.call_args[0][0]
    assert isinstance(call_args, IOCRequest)
    assert call_args.ioc_value == "evil.example.com"
    assert call_args.ioc_type == "domain"


def test_enrich_ioc_vendor_error_raises_execution_error():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="enrich_ioc", source="fallback"
    )
    mock_adapter = _mock_adapter(error=VendorError("timeout", vendor="xsoar"))
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        with pytest.raises(ExecutionError, match="IOC enrichment failed"):
            svc.enrich_ioc(_ctx())


# ---------------------------------------------------------------------------
# ExecutionService — block_indicator
# ---------------------------------------------------------------------------

def test_block_indicator_returns_action_result():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="block_indicator", source="fallback"
    )
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        result = svc.block_indicator(_ctx(action="block_indicator"))

    assert result.success is True
    mock_adapter.block_indicator.assert_called_once()


def test_block_indicator_vendor_error_raises_execution_error():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="block_indicator", source="fallback"
    )
    mock_adapter = _mock_adapter(error=VendorError("api error", vendor="xsoar"))
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        with pytest.raises(ExecutionError, match="Indicator block failed"):
            svc.block_indicator(_ctx(action="block_indicator"))


# ---------------------------------------------------------------------------
# ExecutionService — isolate_host
# ---------------------------------------------------------------------------

def test_isolate_host_returns_action_result():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="isolate_host", source="fallback"
    )
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        result = svc.isolate_host(_ctx(action="isolate_host", target_value="WORKSTATION-042"))

    assert result.success is True
    mock_adapter.isolate_host.assert_called_once()


def test_isolate_host_passes_correct_isolation_request():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="isolate_host", source="fallback"
    )
    mock_adapter = _mock_adapter()
    svc = ExecutionService(router=mock_router)

    ctx = ExecutionContext(
        tenant_id="tenant_a",
        requested_by="eng@test.com",
        action="isolate_host",
        target_type="hostname",
        target_value="WORKSTATION-042",
        environment="prod",
        asset_class="workstation",
        reason="Suspected compromise",
    )
    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        svc.isolate_host(ctx)

    call_args = mock_adapter.isolate_host.call_args[0][0]
    assert isinstance(call_args, HostIsolationRequest)
    assert call_args.hostname == "WORKSTATION-042"
    assert call_args.reason == "Suspected compromise"
    assert call_args.asset_class == "workstation"


def test_isolate_host_vendor_error_raises_execution_error():
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="xsoar", tenant_id="tenant_a", action="isolate_host", source="fallback"
    )
    mock_adapter = _mock_adapter(error=VendorError("host unreachable", vendor="xsoar"))
    svc = ExecutionService(router=mock_router)

    with patch("core.execution_service.get_adapter", return_value=mock_adapter):
        with pytest.raises(ExecutionError, match="Host isolation failed"):
            svc.isolate_host(_ctx(action="isolate_host"))


# ---------------------------------------------------------------------------
# ExecutionService — unknown vendor
# ---------------------------------------------------------------------------

def test_unknown_vendor_raises_execution_error():
    from integrations.vendors.factory import UnknownVendorError
    mock_router = MagicMock()
    mock_router.resolve.return_value = VendorResolution(
        vendor_key="nonexistent_vendor", tenant_id="tenant_a",
        action="enrich_ioc", source="fallback"
    )
    svc = ExecutionService(router=mock_router)

    with patch(
        "core.execution_service.get_adapter",
        side_effect=UnknownVendorError("No adapter for nonexistent_vendor"),
    ):
        with pytest.raises(ExecutionError):
            svc.enrich_ioc(_ctx())
