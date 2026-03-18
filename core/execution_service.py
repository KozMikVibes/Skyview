from __future__ import annotations

"""Execution Service — dispatches approved actions to the correct vendor adapter.

This is the lowest layer of the action pipeline that actually calls vendor APIs.
It sits below ActionService and is only invoked after:
  1. RBAC has been validated (ActionService)
  2. Policy has been evaluated (PolicyEngine)
  3. Approval has been granted if required (ApprovalWorkflow)

The ExecutionService:
  - Resolves the vendor via VendorRouter
  - Gets the concrete adapter via the factory
  - Calls the adapter method
  - Returns a normalised ActionResult
  - Raises ExecutionError on failure (wraps VendorError)

It does NOT:
  - Perform RBAC checks
  - Evaluate policy
  - Write audit logs (ActionService owns that)
  - Accept tenant_id from UI input (always from ActionService context)
"""

import logging
from dataclasses import dataclass
from typing import Any

from core.vendor_router import VendorRouter
from integrations.vendors.base import (
    ActionResult, HostIsolationRequest, IOCRequest, VendorError,
)
from integrations.vendors.factory import UnknownVendorError, get_adapter

logger = logging.getLogger(__name__)


class ExecutionError(Exception):
    """Raised when the ExecutionService cannot complete an action.

    The message is safe to surface in the UI.
    """


@dataclass
class ExecutionContext:
    """All context needed to execute an action."""
    tenant_id: str
    requested_by: str
    action: str
    target_type: str
    target_value: str
    environment: str = "unknown"
    asset_class: str = "unknown"
    reason: str = ""
    vendor_override: str | None = None   # from PolicyDecision.selected_vendor
    metadata: dict[str, Any] | None = None


class ExecutionService:
    """Dispatches actions to vendor adapters.

    Args:
        router: VendorRouter instance.  If None, a default router is created
                that reads from st.secrets at call time.
    """

    def __init__(self, router: VendorRouter | None = None) -> None:
        self._router = router or VendorRouter()

    def _resolve_vendor(self, ctx: ExecutionContext) -> str:
        """Return the vendor key to use for this execution context."""
        if ctx.vendor_override:
            logger.debug(
                "execution: using policy vendor_override=%s for tenant=%s action=%s",
                ctx.vendor_override, ctx.tenant_id, ctx.action,
            )
            return ctx.vendor_override
        resolution = self._router.resolve(ctx.tenant_id, ctx.action)
        return resolution.vendor_key

    def _get_adapter(self, vendor_key: str):  # type: ignore[return]
        try:
            return get_adapter(vendor_key)
        except UnknownVendorError as exc:
            raise ExecutionError(str(exc)) from exc

    # ------------------------------------------------------------------
    # Public action methods
    # ------------------------------------------------------------------

    def enrich_ioc(self, ctx: ExecutionContext) -> ActionResult:
        """Enrich an IOC via the resolved vendor adapter."""
        vendor_key = self._resolve_vendor(ctx)
        adapter = self._get_adapter(vendor_key)
        request = IOCRequest(
            ioc_value=ctx.target_value,
            ioc_type=ctx.target_type,
            tenant_id=ctx.tenant_id,
            requested_by=ctx.requested_by,
            metadata=ctx.metadata or {},
        )
        try:
            result = adapter.enrich_ioc(request)
            logger.info(
                "execution:enrich_ioc tenant=%s vendor=%s resource=%s status=%s",
                ctx.tenant_id, vendor_key, ctx.target_value, result.status,
            )
            return result
        except VendorError as exc:
            logger.error(
                "execution:enrich_ioc FAILED tenant=%s vendor=%s resource=%s: %s",
                ctx.tenant_id, vendor_key, ctx.target_value, exc,
            )
            raise ExecutionError(f"IOC enrichment failed via {vendor_key}: {exc}") from exc

    def block_indicator(self, ctx: ExecutionContext) -> ActionResult:
        """Block an indicator via the resolved vendor adapter."""
        vendor_key = self._resolve_vendor(ctx)
        adapter = self._get_adapter(vendor_key)
        request = IOCRequest(
            ioc_value=ctx.target_value,
            ioc_type=ctx.target_type,
            tenant_id=ctx.tenant_id,
            requested_by=ctx.requested_by,
            metadata=ctx.metadata or {},
        )
        try:
            result = adapter.block_indicator(request)
            logger.info(
                "execution:block_indicator tenant=%s vendor=%s resource=%s status=%s",
                ctx.tenant_id, vendor_key, ctx.target_value, result.status,
            )
            return result
        except VendorError as exc:
            logger.error(
                "execution:block_indicator FAILED tenant=%s vendor=%s resource=%s: %s",
                ctx.tenant_id, vendor_key, ctx.target_value, exc,
            )
            raise ExecutionError(f"Indicator block failed via {vendor_key}: {exc}") from exc

    def isolate_host(self, ctx: ExecutionContext) -> ActionResult:
        """Isolate a host via the resolved vendor adapter."""
        vendor_key = self._resolve_vendor(ctx)
        adapter = self._get_adapter(vendor_key)
        request = HostIsolationRequest(
            hostname=ctx.target_value,
            tenant_id=ctx.tenant_id,
            requested_by=ctx.requested_by,
            reason=ctx.reason,
            environment=ctx.environment,
            asset_class=ctx.asset_class,
            metadata=ctx.metadata or {},
        )
        try:
            result = adapter.isolate_host(request)
            logger.info(
                "execution:isolate_host tenant=%s vendor=%s resource=%s status=%s",
                ctx.tenant_id, vendor_key, ctx.target_value, result.status,
            )
            return result
        except VendorError as exc:
            logger.error(
                "execution:isolate_host FAILED tenant=%s vendor=%s resource=%s: %s",
                ctx.tenant_id, vendor_key, ctx.target_value, exc,
            )
            raise ExecutionError(f"Host isolation failed via {vendor_key}: {exc}") from exc
