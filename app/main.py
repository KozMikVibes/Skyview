from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

"""Skyview — application entry point.

Session state keys (set by auth layer, consumed by all pages):
    user          — str: authenticated user email
    tenant_id     — str: resolved SOC tenant identifier
    role          — str: viewer | analyst | engineer | admin
    permissions   — set[str]: derived from role via ROLE_PERMISSIONS
    tier          — str: "1" | "2" | "3" | "4" (monetization tier)
    environment   — str: "prod" | "staging" | "lab" | "unknown"

Services injected into session state (consumed by ActionService):
    _policy_engine    — PolicyEngine
    _vendor_router    — VendorRouter
    _execution_svc    — ExecutionService
"""

import logging

import streamlit as st

from app.utils.config import APP_ENV, USE_MOCK_DATA
from app.utils.debug import render_debug_toggle
from auth.auth_rbac import get_user_context, require_login
from auth.tenant_context import get_tenant_context
from core.audit import log_login, log_page_access
from core.execution_service import ExecutionService
from core.permissions import ROLE_PERMISSIONS
from core.policy_engine import PolicyEngine
from core.vendor_router import VendorRouter

logger = logging.getLogger(__name__)

st.set_page_config(
    page_title="Skyview",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Service initialisation (once per session)
# ---------------------------------------------------------------------------

def _init_services() -> None:
    """Construct and cache shared services in session state."""
    if st.session_state.get("_services_initialised"):
        return

    # PolicyEngine: load rules from secrets if present, else use defaults.
    try:
        rules_cfg = list(st.secrets.get("policy_engine", {}).get("rules", []))
        policy = PolicyEngine.from_config(rules_cfg) if rules_cfg else PolicyEngine()
    except Exception:
        policy = PolicyEngine()

    # VendorRouter: reads tenant_vendors from secrets lazily.
    router = VendorRouter()

    # ExecutionService: uses the router above.
    execution = ExecutionService(router=router)

    st.session_state["_policy_engine"] = policy
    st.session_state["_vendor_router"] = router
    st.session_state["_execution_svc"] = execution
    st.session_state["_services_initialised"] = True


# ---------------------------------------------------------------------------
# Session resolution
# ---------------------------------------------------------------------------

def _require_demo_password() -> None:
    """Block access behind a demo password gate.

    Reads demo_password from st.secrets. If not set, gate is skipped.
    Stores auth state in session so the check only runs once per session.
    """
    demo_pwd = st.secrets.get("demo_password", "")
    if not demo_pwd:
        return  # no password configured — skip gate
    if st.session_state.get("_demo_authenticated"):
        return

    st.title("🛡️ Skyview")
    st.caption("Security Operations Dashboard")
    pwd = st.text_input("Enter demo password", type="password", key="_demo_pwd_input")
    if pwd == demo_pwd:
        st.session_state["_demo_authenticated"] = True
        st.rerun()
    elif pwd:
        st.error("Incorrect password.")
    st.stop()


def _resolve_session() -> None:
    """Authenticate the user and populate session state.

    Dev/mock mode: injects a stub session directly (no OIDC round-trip).
    Production: delegates to require_login() → get_user_context() → get_tenant_context().

    Boot sequence must complete before any page renders.
    """
    if st.session_state.get("_session_resolved"):
        return

    if USE_MOCK_DATA or APP_ENV == "dev" or st.session_state.get("_demo_authenticated"):
        _inject_dev_session()
    else:
        # Production path — Streamlit native auth (st.login / st.user)
        require_login()
        user_ctx = get_user_context()
        get_tenant_context(user_ctx["email"])
        log_login(
            user=user_ctx["email"],
            tenant_id=st.session_state["tenant_id"],
            outcome="success",
            reason="oidc",
        )

    st.session_state["_session_resolved"] = True


def _inject_dev_session() -> None:
    """Inject a mock engineer session for local development.

    Populates session state directly so get_user_context() finds it via the
    dev/mock fallback path (reads from session_state when st.user is absent).

    NEVER use this path in production.
    """
    if "user" not in st.session_state:
        st.session_state["user"] = "dev-engineer@example.com"
        st.session_state["user_name"] = "Dev Engineer"
        st.session_state["tenant_id"] = "tenant_dev"
        st.session_state["role"] = "engineer"
        st.session_state["permissions"] = set(ROLE_PERMISSIONS["engineer"])
        st.session_state["tier"] = "3"
        st.session_state["environment"] = "lab"
        st.session_state["_user_context_resolved"] = True
        st.session_state["_tenant_context_resolved"] = True
        log_login(
            user="dev-engineer@example.com",
            tenant_id="tenant_dev",
            outcome="success",
            reason="dev stub",
        )


# ---------------------------------------------------------------------------
# Sidebar identity display
# ---------------------------------------------------------------------------

def _render_sidebar_identity() -> None:
    user = st.session_state.get("user", "—")
    tenant = st.session_state.get("tenant_id", "—")
    role = st.session_state.get("role", "—")
    tier = st.session_state.get("tier", "—")
    st.sidebar.caption(f"👤 {user}")
    st.sidebar.caption(f"🏢 Tenant: `{tenant}`")
    st.sidebar.caption(f"🔑 Role: `{role}` · Tier {tier}")
    st.sidebar.divider()
    st.sidebar.page_link("main.py", label="Home", icon="🏠")
    st.sidebar.page_link("pages/1_Executive_Overview.py", label="Executive Overview", icon="📊")
    st.sidebar.page_link("pages/2_Threat_Intelligence.py", label="Threat Intelligence", icon="🔍")
    st.sidebar.page_link("pages/3_Incidents_Response.py", label="Incidents & Response", icon="🚨")
    st.sidebar.page_link("pages/4_MITRE_Coverage.py", label="MITRE Coverage", icon="🗺️")
    st.sidebar.page_link("pages/5_Hunt_Operations.py", label="Hunt Operations", icon="🎯")
    st.sidebar.page_link("pages/6_Automation_Health.py", label="Automation Health", icon="⚙️")
    st.sidebar.page_link("pages/7_Approvals.py", label="Approval Queue", icon="🔐")
    st.sidebar.divider()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_require_demo_password()
_init_services()
_resolve_session()
_render_sidebar_identity()
render_debug_toggle()

if USE_MOCK_DATA:
    st.sidebar.caption("⚠️ Mock data active — not connected to live sources.")

log_page_access(
    user=st.session_state.get("user", "unknown"),
    tenant_id=st.session_state.get("tenant_id", "unknown"),
    page="home",
)

st.title("Skyview")
st.caption("Threat Intelligence · Detection Engineering · Hunt Operations · Response")

st.markdown(
    """
    Use the sidebar to navigate between pages.

    **Available pages:**
    - Executive Overview
    - Threat Intelligence
    - Incidents & Response
    - MITRE Coverage
    - Hunt Operations
    - Automation Health
    """
)
