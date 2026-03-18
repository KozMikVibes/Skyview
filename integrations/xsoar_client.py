from __future__ import annotations

"""XSOAR integration client — playbook-driven, tenant-aware.

Design philosophy:
  All actions are expressed as playbook invocations rather than direct vendor
  commands (e.g. "block IP via firewall rule").  This is intentional:

  1. Vendor independence — the UI never encodes assumptions about which
     firewall, EDR, or threat-intel platform sits behind the action.  The
     playbook owns that logic.  Swapping vendors means updating the playbook,
     not the platform code.

  2. Auditability — XSOAR records every playbook run with its own audit trail.
     The platform's audit log captures the *intent*; XSOAR captures the
     *execution*.  Together they give a complete picture.

  3. Consistency — enrichment, blocking, and isolation all follow the same
     create-incident → run-playbook pattern.  New action types slot in without
     changing the client interface.

Tenant isolation:
  Every method that touches XSOAR data accepts a `tenant_id` parameter and
  injects it into the incident's custom fields.  XSOAR-side playbooks can
  filter or route by this field.  The client itself does NOT enforce cross-
  tenant isolation — that is the responsibility of the ActionService layer
  above it, which validates the caller's tenant before invoking these methods.

Extending for vendor-specific adapters:
  Replace or subclass XSOARClient with a VendorXClient that implements the
  same interface (create_incident, run_playbook, get_incidents, enrich_ioc,
  block_indicator, isolate_host).  The ActionService and UI modules never
  import the concrete client directly — they receive it via dependency
  injection or a factory, so the swap is transparent.
"""

import logging
from typing import Any

import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from app.utils.config import REQUEST_TIMEOUT, USE_MOCK_DATA, VERIFY_SSL, XSOAR_API_KEY, XSOAR_BASE_URL
from integrations.mock_data import get_mock_incidents

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Playbook name constants — single source of truth.
# Update here when playbook names change in XSOAR; nowhere else.
# ---------------------------------------------------------------------------
PB_IOC_ENRICHMENT = "PB - IOC Enrichment"
PB_BLOCK_INDICATOR = "PB - Block Indicator"
PB_ISOLATE_HOST = "PB - Isolate Host"


class XSOARError(Exception):
    """Raised when the XSOAR API returns an error or is unreachable.

    Carries http_status (int | None) and a sanitized message safe to display
    in the UI.  Never includes raw credentials or full response bodies.
    """

    def __init__(self, message: str, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class XSOARClient:
    """Tenant-aware XSOAR client.

    Credentials are resolved in this order:
      1. st.secrets["xsoar"][tenant_id] — per-tenant credentials (production)
      2. XSOAR_BASE_URL / XSOAR_API_KEY env vars — single-tenant / dev fallback

    Pass tenant_id at construction time to load the correct credentials.
    No credential is accepted as a method argument.

    Usage:
        client = XSOARClient(tenant_id="tenant_a")
        result = client.enrich_ioc("8.8.8.8", "ip", tenant_id="tenant_a", user="analyst@example.com")
    """

    def __init__(self, tenant_id: str = "") -> None:
        base_url, api_key = self._resolve_credentials(tenant_id)
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key  # never logged, never returned
        self.timeout = REQUEST_TIMEOUT
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": self._api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

    @staticmethod
    def _resolve_credentials(tenant_id: str) -> tuple[str, str]:
        """Return (base_url, api_key) for the given tenant.

        Tries st.secrets["xsoar"][tenant_id] first, then falls back to env vars.
        Never raises — returns empty strings if nothing is configured (triggers mock path).
        """
        if tenant_id:
            try:
                import streamlit as st
                tenant_cfg = st.secrets.get("xsoar", {}).get(tenant_id, {})
                if tenant_cfg.get("base_url") and tenant_cfg.get("api_key"):
                    return str(tenant_cfg["base_url"]), str(tenant_cfg["api_key"])
            except Exception:
                pass  # st not available (e.g. in tests) — fall through to env
        return XSOAR_BASE_URL, XSOAR_API_KEY

    # ------------------------------------------------------------------
    # Internal transport
    # ------------------------------------------------------------------

    @retry(wait=wait_exponential(min=1, max=8), stop=stop_after_attempt(3))
    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """POST to XSOAR with retry/backoff.  Raises XSOARError on failure."""
        url = f"{self.base_url}{path}"
        try:
            response = self._session.post(
                url,
                json=payload,
                timeout=self.timeout,
                verify=VERIFY_SSL,
            )
            response.raise_for_status()
            return response.json()
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise XSOARError(
                f"XSOAR API error on {path}: HTTP {status}", http_status=status
            ) from exc
        except requests.RequestException as exc:
            raise XSOARError(f"XSOAR request failed on {path}: {exc}") from exc

    @retry(wait=wait_exponential(min=1, max=8), stop=stop_after_attempt(3))
    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """GET from XSOAR with retry/backoff.  Raises XSOARError on failure."""
        url = f"{self.base_url}{path}"
        try:
            response = self._session.get(
                url,
                params=params,
                timeout=self.timeout,
                verify=VERIFY_SSL,
            )
            response.raise_for_status()
            return response.json()
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise XSOARError(
                f"XSOAR API error on {path}: HTTP {status}", http_status=status
            ) from exc
        except requests.RequestException as exc:
            raise XSOARError(f"XSOAR request failed on {path}: {exc}") from exc

    # ------------------------------------------------------------------
    # Core XSOAR primitives
    # ------------------------------------------------------------------

    def create_incident(
        self,
        name: str,
        incident_type: str,
        custom_fields: dict[str, Any],
        tenant_id: str,
    ) -> dict[str, Any]:
        """Create an XSOAR incident and return the created incident dict.

        Tenant isolation: tenant_id is injected into customFields so that
        XSOAR-side playbooks and routing rules can filter by tenant.
        """
        payload = {
            "name": name,
            "type": incident_type,
            "customFields": {
                **custom_fields,
                "tenantid": tenant_id,  # always injected — never optional
            },
        }
        data = self._post("/incident", payload)
        # Validate response shape before accessing fields
        if not isinstance(data, dict) or "id" not in data:
            raise XSOARError("XSOAR create_incident returned unexpected response shape")
        return data

    def run_playbook(
        self,
        playbook_name: str,
        incident_id: str,
        tenant_id: str,
    ) -> dict[str, Any]:
        """Trigger a named playbook on an existing incident.

        Returns the playbook run status dict from XSOAR.
        Raises XSOARError if the playbook cannot be started.
        """
        payload = {
            "incidentId": incident_id,
            "playbookName": playbook_name,
            "customFields": {"tenantid": tenant_id},
        }
        data = self._post("/playbook/run", payload)
        if not isinstance(data, dict):
            raise XSOARError("XSOAR run_playbook returned unexpected response shape")
        return data

    def get_incidents(self, tenant_id: str, size: int = 100) -> list[dict[str, Any]]:
        """Retrieve incidents scoped to tenant_id.

        Falls back to mock data when USE_MOCK_DATA is True or credentials
        are absent.  Mock data is not filtered by tenant — callers must apply
        enforce_tenant_access() from the data access layer.
        """
        if USE_MOCK_DATA or not self.base_url or not self._api_key:
            logger.debug("get_incidents: using mock data (tenant=%s)", tenant_id)
            return get_mock_incidents()

        payload = {
            "size": size,
            "filter": {
                "query": f'customFields.tenantid:"{tenant_id}"',
            },
            "sort": [{"modified": {"order": "desc"}}],
        }
        data = self._post("/incidents/search", payload)
        if not isinstance(data, dict):
            raise XSOARError("XSOAR get_incidents returned unexpected response shape")
        return data.get("data", [])

    # ------------------------------------------------------------------
    # High-level action helpers
    # Playbook-driven: each action creates an incident carrying the action
    # inputs in custom fields, then triggers the appropriate playbook.
    # The playbook owns all vendor-specific execution logic.
    # ------------------------------------------------------------------

    def enrich_ioc(
        self,
        ioc_value: str,
        ioc_type: str,
        tenant_id: str,
        user: str,
    ) -> dict[str, Any]:
        """Enrich an IOC by triggering PB - IOC Enrichment.

        Creates a staging incident with the IOC value and type in custom
        fields, then runs the enrichment playbook.  Returns the playbook
        run status.

        Permission required: run_hunts (analyst+)
        """
        incident = self.create_incident(
            name=f"[Enrichment] {ioc_type.upper()}: {ioc_value}",
            incident_type="IOC Enrichment",
            custom_fields={
                "iocvalue": ioc_value,
                "ioctype": ioc_type,
                "requestedby": user,
            },
            tenant_id=tenant_id,
        )
        return self.run_playbook(PB_IOC_ENRICHMENT, incident["id"], tenant_id)

    def block_indicator(
        self,
        ioc_value: str,
        ioc_type: str,
        tenant_id: str,
        user: str,
    ) -> dict[str, Any]:
        """Block an indicator by triggering PB - Block Indicator.

        Creates a staging incident with the indicator details, then runs
        the blocking playbook.  The playbook decides which enforcement
        points to use (firewall, proxy, EDR) — the platform does not.

        Permission required: execute_playbooks (engineer+)
        """
        incident = self.create_incident(
            name=f"[Block] {ioc_type.upper()}: {ioc_value}",
            incident_type="Indicator Block",
            custom_fields={
                "iocvalue": ioc_value,
                "ioctype": ioc_type,
                "requestedby": user,
            },
            tenant_id=tenant_id,
        )
        return self.run_playbook(PB_BLOCK_INDICATOR, incident["id"], tenant_id)

    def isolate_host(
        self,
        hostname: str,
        tenant_id: str,
        user: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Isolate a host by triggering PB - Isolate Host.

        Creates a staging incident with the hostname and isolation reason,
        then runs the isolation playbook.  The playbook owns EDR/NDR
        integration — the platform only expresses the intent.

        Permission required: execute_playbooks (engineer+)
        """
        incident = self.create_incident(
            name=f"[Isolate] Host: {hostname}",
            incident_type="Host Isolation",
            custom_fields={
                "hostname": hostname,
                "isolationreason": reason,
                "requestedby": user,
            },
            tenant_id=tenant_id,
        )
        return self.run_playbook(PB_ISOLATE_HOST, incident["id"], tenant_id)
