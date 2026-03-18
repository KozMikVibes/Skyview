from __future__ import annotations

"""Tenant context — maps authenticated users to their SOC tenant.

WHY TENANT BINDING IS A SECURITY BOUNDARY:
  In a multi-tenant SOC platform, tenant_id is the primary data isolation key.
  Every query, every action, every audit record is scoped to a tenant.  If
  tenant resolution is wrong — or missing — a user could see another client's
  incidents, indicators, or approval requests.  This module is the trust anchor:
  it is the only place where email → tenant_id resolution happens, and it fails
  explicitly rather than silently falling back to a default tenant.

WHY THIS IS SEPARATE FROM auth_rbac.py:
  Role assignment and tenant binding are orthogonal.  A user's role can change
  (e.g. promoted from analyst to engineer) without changing their tenant.  A
  tenant can be reconfigured (new XSOAR endpoint, new tier) without touching
  RBAC.  Keeping them separate makes each independently auditable and testable.

Secrets structure expected in .streamlit/secrets.toml:

    [authz.tenant_map]
    "analyst@clienta.com" = "tenant_a"
    "engineer@clienta.com" = "tenant_a"
    "admin@clientb.com"    = "tenant_b"

    [tenant_tiers]
    tenant_a = "3"
    tenant_b = "1"

    [tenant_environments]
    tenant_a = "prod"
    tenant_b = "staging"
"""

import logging
from typing import TypedDict

import streamlit as st

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tenant context type
# ---------------------------------------------------------------------------

class TenantContext(TypedDict):
    """Resolved tenant context for the current user."""
    tenant_id: str
    tier: str          # "1" | "2" | "3" | "4"
    environment: str   # "prod" | "staging" | "lab" | "unknown"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _load_tenant_map() -> dict[str, str]:
    """Load email → tenant_id mapping from st.secrets["authz"]["tenant_map"]."""
    try:
        return {
            _normalize_email(k): str(v)
            for k, v in st.secrets.get("authz", {}).get("tenant_map", {}).items()
        }
    except Exception as exc:
        logger.error("Failed to load authz.tenant_map from secrets: %s", exc)
        return {}


def _load_tenant_tiers() -> dict[str, str]:
    try:
        return {str(k): str(v) for k, v in st.secrets.get("tenant_tiers", {}).items()}
    except Exception:
        return {}


def _load_tenant_environments() -> dict[str, str]:
    try:
        return {str(k): str(v) for k, v in st.secrets.get("tenant_environments", {}).items()}
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_user_tenant(email: str) -> str:
    """Resolve the tenant_id for a given email address.

    Args:
        email: Authenticated user email (will be normalized to lowercase).

    Returns:
        tenant_id string.

    Raises:
        ValueError: If no tenant mapping exists for this email.
                    Fails explicitly — never silently assigns a default tenant.
    """
    normalized = _normalize_email(email)
    tenant_map = _load_tenant_map()

    if normalized not in tenant_map:
        raise ValueError(
            f"No tenant mapping found for {email!r}. "
            "Add an entry to [authz.tenant_map] in secrets.toml."
        )

    tenant_id = tenant_map[normalized]
    logger.debug("tenant_context: email=%s → tenant_id=%s", normalized, tenant_id)
    return tenant_id


def get_tenant_context(email: str) -> TenantContext:
    """Build the full TenantContext for a user.

    Resolves tenant_id, tier, and environment.  Populates st.session_state
    so the rest of the app can read them without re-resolving.

    Args:
        email: Authenticated user email.

    Returns:
        TenantContext with tenant_id, tier, and environment.

    Raises:
        ValueError: If no tenant mapping exists for this email.
    """
    # Return cached context if already resolved this session
    if st.session_state.get("_tenant_context_resolved"):
        return TenantContext(
            tenant_id=st.session_state["tenant_id"],
            tier=st.session_state.get("tier", "1"),
            environment=st.session_state.get("environment", "unknown"),
        )

    tenant_id = get_user_tenant(email)
    tiers = _load_tenant_tiers()
    environments = _load_tenant_environments()

    tier = tiers.get(tenant_id, "1")
    environment = environments.get(tenant_id, "unknown")

    # Populate session state — single source of truth for the rest of the app
    st.session_state["tenant_id"] = tenant_id
    st.session_state["tier"] = tier
    st.session_state["environment"] = environment
    st.session_state["_tenant_context_resolved"] = True

    logger.info(
        "tenant_context: tenant_id=%s tier=%s environment=%s",
        tenant_id, tier, environment,
    )

    return TenantContext(tenant_id=tenant_id, tier=tier, environment=environment)
