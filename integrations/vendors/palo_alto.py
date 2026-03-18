from __future__ import annotations

"""Palo Alto Networks vendor adapter — playbook-driven via XSOAR.

Covers PAN-OS (NGFW), Panorama, and WildFire integrations.
All enforcement actions are expressed as XSOAR playbook invocations.
WildFire verdict lookups and PAN-OS address object creation live inside
the playbooks, not here.
"""

import logging

from integrations.vendors.base import (
    ActionResult, HostIsolationRequest, IOCRequest, VendorAdapter, VendorError,
)
from integrations.xsoar_client import XSOARClient, XSOARError

logger = logging.getLogger(__name__)

_VENDOR = "palo_alto"


class PaloAltoAdapter(VendorAdapter):
    """Vendor adapter for Palo Alto Networks (PAN-OS / Panorama), orchestrated via XSOAR."""

    def __init__(self, xsoar: XSOARClient | None = None) -> None:
        self._xsoar = xsoar

    def _client(self, tenant_id: str) -> XSOARClient:
        return self._xsoar if self._xsoar is not None else XSOARClient(tenant_id=tenant_id)

    @property
    def vendor_key(self) -> str:
        return _VENDOR

    def enrich_ioc(self, request: IOCRequest) -> ActionResult:
        try:
            result = self._client(request.tenant_id).enrich_ioc(
                ioc_value=request.ioc_value,
                ioc_type=request.ioc_type,
                tenant_id=request.tenant_id,
                user=request.requested_by,
            )
            return ActionResult(
                success=True, vendor=_VENDOR, action="enrich_ioc",
                resource=request.ioc_value,
                status=result.get("status", "submitted"),
                playbook_run_id=result.get("id"),
                raw={k: v for k, v in result.items() if k not in ("apiKey",)},
            )
        except XSOARError as exc:
            raise VendorError(str(exc), vendor=_VENDOR, http_status=exc.http_status) from exc

    def block_indicator(self, request: IOCRequest) -> ActionResult:
        try:
            result = self._client(request.tenant_id).block_indicator(
                ioc_value=request.ioc_value,
                ioc_type=request.ioc_type,
                tenant_id=request.tenant_id,
                user=request.requested_by,
            )
            return ActionResult(
                success=True, vendor=_VENDOR, action="block_indicator",
                resource=request.ioc_value,
                status=result.get("status", "submitted"),
                playbook_run_id=result.get("id"),
                raw={k: v for k, v in result.items() if k not in ("apiKey",)},
            )
        except XSOARError as exc:
            raise VendorError(str(exc), vendor=_VENDOR, http_status=exc.http_status) from exc

    def isolate_host(self, request: HostIsolationRequest) -> ActionResult:
        # PAN-OS does not natively isolate endpoints; route through XSOAR PB
        # which may invoke GlobalProtect quarantine or a connected EDR.
        try:
            result = self._client(request.tenant_id).isolate_host(
                hostname=request.hostname,
                tenant_id=request.tenant_id,
                user=request.requested_by,
                reason=request.reason,
            )
            return ActionResult(
                success=True, vendor=_VENDOR, action="isolate_host",
                resource=request.hostname,
                status=result.get("status", "submitted"),
                playbook_run_id=result.get("id"),
                raw={k: v for k, v in result.items() if k not in ("apiKey",)},
            )
        except XSOARError as exc:
            raise VendorError(str(exc), vendor=_VENDOR, http_status=exc.http_status) from exc
