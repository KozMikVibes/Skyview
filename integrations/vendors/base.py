from __future__ import annotations

"""Vendor adapter base — abstract interface for all security tool integrations.

Every vendor adapter (XSOAR, CrowdStrike, Cortex XDR, etc.) implements this
interface.  The ExecutionService calls only these methods — it never imports
a concrete adapter directly.  Swapping vendors means registering a new adapter
in the factory; no other code changes.

Design notes:
  - All methods are synchronous.  Async support can be added via a wrapper.
  - Adapters must NOT perform RBAC or tenant validation — that is the
    responsibility of the ActionService layer above them.
  - Adapters must raise VendorError (or a subclass) on failure.
  - Adapters must never log secrets, tokens, or full response payloads.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Shared request / result types
# ---------------------------------------------------------------------------

@dataclass
class IOCRequest:
    """Input for IOC enrichment and indicator blocking actions."""
    ioc_value: str
    ioc_type: str          # "ip" | "domain" | "url" | "hash"
    tenant_id: str
    requested_by: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class HostIsolationRequest:
    """Input for host isolation actions."""
    hostname: str
    tenant_id: str
    requested_by: str
    reason: str = ""
    environment: str = "unknown"
    asset_class: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ActionResult:
    """Normalised result returned by every vendor adapter method."""
    success: bool
    vendor: str
    action: str
    resource: str
    status: str                          # vendor-reported status string
    playbook_run_id: str | None = None   # if playbook-driven
    raw: dict[str, Any] = field(default_factory=dict)  # sanitised vendor response
    error: str | None = None


# ---------------------------------------------------------------------------
# Vendor error
# ---------------------------------------------------------------------------

class VendorError(Exception):
    """Raised by vendor adapters on API or execution failure.

    The message must be safe to surface in the UI — no credentials or raw
    response bodies.
    """
    def __init__(self, message: str, vendor: str, http_status: int | None = None) -> None:
        super().__init__(message)
        self.vendor = vendor
        self.http_status = http_status


# ---------------------------------------------------------------------------
# Abstract base adapter
# ---------------------------------------------------------------------------

class VendorAdapter(ABC):
    """Abstract base class for all vendor adapters.

    Subclasses must implement all three action methods.
    """

    @property
    @abstractmethod
    def vendor_key(self) -> str:
        """Unique identifier for this vendor (e.g. 'xsoar', 'crowdstrike')."""

    @abstractmethod
    def enrich_ioc(self, request: IOCRequest) -> ActionResult:
        """Enrich an IOC and return normalised results.

        Raises VendorError on failure.
        """

    @abstractmethod
    def block_indicator(self, request: IOCRequest) -> ActionResult:
        """Block an indicator at the enforcement point.

        Raises VendorError on failure.
        """

    @abstractmethod
    def isolate_host(self, request: HostIsolationRequest) -> ActionResult:
        """Isolate a host from the network.

        Raises VendorError on failure.
        """
