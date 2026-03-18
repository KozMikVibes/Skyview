from __future__ import annotations

"""XSOAR Vendor Adapter — wraps XSOARClient for the vendor execution layer.

This adapter handles the generic XSOAR path (not Cortex XDR).
It delegates to XSOARClient which reads credentials from environment
variables / st.secrets at construction time.
"""

import logging

from integrations.vendors.base import (
    ActionResult,
    HostIsolationRequest,
    IOCRequest,
    VendorAdapter,
    VendorError,
)
from integrations.xsoar_client import XSOARClient

logger = logging.getLogger(__name__)

_PLAYBOOK_MAP: dict[str, str] = {
    "enrich_ioc":      "PB - IOC Enrichment",
    "block_indicator": "PB - Block Indicator",
    "isolate_host":    "PB - Isolate Host",
}


class XSOARAdapter(VendorAdapter):
    """Vendor adapter that routes actions through XSOAR playbooks."""

    vendor_key = "xsoar"

    def __init__(self) -> None:
        self._client = XSOARClient(tenant_id="")

    def _run_playbook(self, action: str, inputs: dict) -> ActionResult:
        playbook = _PLAYBOOK_MAP.get(action, action)
        try:
            run_id = self._client.trigger_playbook(
                playbook_name=playbook,
                inputs=inputs,
            )
            return ActionResult(
                success=True,
                vendor=self.vendor_key,
                action=action,
                resource=inputs.get("target_value", ""),
                playbook_run_id=run_id,
                status="triggered",
                raw={},
            )
        except Exception as exc:
            logger.error("XSOARAdapter.%s failed: %s", action, exc)
            raise VendorError(str(exc), vendor=self.vendor_key) from exc

    def enrich_ioc(self, request: IOCRequest) -> ActionResult:
        return self._run_playbook("enrich_ioc", {
            "target_type": request.ioc_type,
            "target_value": request.ioc_value,
            "reason": "",
            "asset_class": "unknown",
            **(request.metadata or {}),
        })

    def block_indicator(self, request: IOCRequest) -> ActionResult:
        return self._run_playbook("block_indicator", {
            "target_type": request.ioc_type,
            "target_value": request.ioc_value,
            "reason": "",
            "asset_class": "unknown",
            **(request.metadata or {}),
        })

    def isolate_host(self, request: HostIsolationRequest) -> ActionResult:
        return self._run_playbook("isolate_host", {
            "target_type": "hostname",
            "target_value": request.hostname,
            "reason": request.reason,
            "asset_class": request.asset_class,
            **(request.metadata or {}),
        })
