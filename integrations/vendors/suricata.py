from __future__ import annotations

"""Suricata vendor adapter — playbook-driven via XSOAR.

Suricata is a network IDS/IPS.  Direct rule management (adding drop rules,
reloading rule sets) is handled inside XSOAR playbooks.  This adapter
triggers those playbooks and normalises the result.

Note: Suricata does not support host isolation natively.  The isolate_host
method raises VendorError to signal that this action is unsupported for
this vendor.  The VendorRouter should not route isolate_host to Suricata.
"""

import logging

from integrations.vendors.base import (
    ActionResult, HostIsolationRequest, IOCRequest, VendorAdapter, VendorError,
)
from integrations.xsoar_client import XSOARClient, XSOARError

logger = logging.getLogger(__name__)

_VENDOR = "suricata"


class SuricataAdapter(VendorAdapter):
    """Vendor adapter for Suricata IDS/IPS, orchestrated via XSOAR."""

    def __init__(self, xsoar: XSOARClient | None = None) -> None:
        self._xsoar = xsoar

    def _client(self, tenant_id: str) -> XSOARClient:
        return self._xsoar if self._xsoar is not None else XSOARClient(tenant_id=tenant_id)

    @property
    def vendor_key(self) -> str:
        return _VENDOR

    def enrich_ioc(self, request: IOCRequest) -> ActionResult:
        # Suricata does not enrich; route through XSOAR enrichment pipeline.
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
        # Triggers a playbook that adds a Suricata drop rule for the indicator.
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
        # Suricata cannot isolate hosts — it is a network sensor, not an EDR.
        raise VendorError(
            "Host isolation is not supported by the Suricata adapter. "
            "Route isolate_host to an EDR vendor (CrowdStrike, Cortex XDR, etc.).",
            vendor=_VENDOR,
        )
