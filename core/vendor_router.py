from __future__ import annotations

"""Vendor Router — resolves which vendor adapter to use for a given tenant + action.

The router reads tenant → vendor mappings from st.secrets (or a fallback
config dict) and returns the appropriate vendor key.  The ExecutionService
then calls the factory to get the concrete adapter.

Configuration (secrets.toml):
    [tenant_vendors]
    tenant_a = "crowdstrike"
    tenant_b = "cortex_xdr"

    # Per-action overrides (optional):
    [tenant_vendor_overrides]
    "tenant_a:isolate_host" = "cortex_xdr"   # use XDR for isolation even if default is CS

Fallback:
    If no mapping is found for a tenant, the router falls back to "xsoar"
    (the generic XSOAR-backed path).  This ensures the platform degrades
    gracefully rather than hard-failing when vendor config is incomplete.

Tenant isolation:
    The router never exposes one tenant's vendor config to another.  All
    lookups are keyed by tenant_id sourced from the authenticated session.
"""

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_FALLBACK_VENDOR = "xsoar"


@dataclass
class VendorResolution:
    """Result of a vendor routing decision."""
    vendor_key: str
    tenant_id: str
    action: str
    source: str  # "per_action_override" | "tenant_default" | "fallback"


class VendorRouter:
    """Resolves tenant + action → vendor key.

    Args:
        config: Dict with optional keys:
            "tenant_vendors"          — {tenant_id: vendor_key}
            "tenant_vendor_overrides" — {"tenant_id:action": vendor_key}
        If None, reads from st.secrets at call time (lazy).
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = config  # None = lazy-load from st.secrets

    def _get_config(self) -> dict[str, Any]:
        if self._config is not None:
            return self._config
        # Lazy load from Streamlit secrets — avoids import-time dependency on st.
        try:
            import streamlit as st
            return {
                "tenant_vendors": dict(st.secrets.get("tenant_vendors", {})),
                "tenant_vendor_overrides": dict(st.secrets.get("tenant_vendor_overrides", {})),
            }
        except Exception:
            return {}

    def resolve(self, tenant_id: str, action: str) -> VendorResolution:
        """Return the vendor key for the given tenant and action.

        Resolution order:
          1. Per-action override: "tenant_id:action" key
          2. Tenant default: tenant_id key
          3. Global fallback: "xsoar"
        """
        cfg = self._get_config()
        tenant_vendors: dict[str, str] = cfg.get("tenant_vendors", {})
        overrides: dict[str, str] = cfg.get("tenant_vendor_overrides", {})

        # 1. Per-action override
        override_key = f"{tenant_id}:{action}"
        if override_key in overrides:
            vendor = overrides[override_key]
            logger.debug(
                "vendor_router: per_action_override tenant=%s action=%s vendor=%s",
                tenant_id, action, vendor,
            )
            return VendorResolution(
                vendor_key=vendor,
                tenant_id=tenant_id,
                action=action,
                source="per_action_override",
            )

        # 2. Tenant default
        if tenant_id in tenant_vendors:
            vendor = tenant_vendors[tenant_id]
            logger.debug(
                "vendor_router: tenant_default tenant=%s action=%s vendor=%s",
                tenant_id, action, vendor,
            )
            return VendorResolution(
                vendor_key=vendor,
                tenant_id=tenant_id,
                action=action,
                source="tenant_default",
            )

        # 3. Fallback
        logger.warning(
            "vendor_router: no mapping for tenant=%s action=%s — using fallback=%s",
            tenant_id, action, _FALLBACK_VENDOR,
        )
        return VendorResolution(
            vendor_key=_FALLBACK_VENDOR,
            tenant_id=tenant_id,
            action=action,
            source="fallback",
        )
