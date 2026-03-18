from __future__ import annotations

"""Vendor adapter factory — resolves a vendor key to a concrete VendorAdapter.

Usage:
    adapter = get_adapter("crowdstrike")
    result = adapter.enrich_ioc(request)

Adding a new vendor:
    1. Create integrations/vendors/my_vendor.py implementing VendorAdapter.
    2. Register it in _REGISTRY below.
    3. No other code changes needed.

The factory does NOT inject credentials.  Each adapter reads its own
credentials from the environment / st.secrets at construction time.
"""

from integrations.vendors.base import VendorAdapter
from integrations.vendors.cortex_xdr import CortexXDRAdapter
from integrations.vendors.crowdstrike import CrowdStrikeAdapter
from integrations.vendors.fortinet import FortinetAdapter
from integrations.vendors.palo_alto import PaloAltoAdapter
from integrations.vendors.suricata import SuricataAdapter
from integrations.vendors.xsoar import XSOARAdapter

# ---------------------------------------------------------------------------
# Registry: vendor_key → adapter class
# ---------------------------------------------------------------------------
_REGISTRY: dict[str, type[VendorAdapter]] = {
    "cortex_xdr":  CortexXDRAdapter,
    "crowdstrike": CrowdStrikeAdapter,
    "fortinet":    FortinetAdapter,
    "palo_alto":   PaloAltoAdapter,
    "suricata":    SuricataAdapter,
    "xsoar":       XSOARAdapter,
}


class UnknownVendorError(Exception):
    """Raised when the requested vendor key is not registered."""


def get_adapter(vendor_key: str) -> VendorAdapter:
    """Return a VendorAdapter instance for the given vendor key.

    Args:
        vendor_key: One of the keys in _REGISTRY (e.g. "crowdstrike").

    Raises:
        UnknownVendorError: If the vendor key is not registered.
    """
    adapter_cls = _REGISTRY.get(vendor_key)
    if adapter_cls is None:
        raise UnknownVendorError(
            f"No adapter registered for vendor {vendor_key!r}. "
            f"Available vendors: {sorted(_REGISTRY)}"
        )
    return adapter_cls()


def available_vendors() -> list[str]:
    """Return the list of registered vendor keys."""
    return sorted(_REGISTRY.keys())
