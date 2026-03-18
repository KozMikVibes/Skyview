from __future__ import annotations

"""Response Actions module — Streamlit UI for analyst/engineer actions.

All actions flow through ActionService.request_action().  The UI never
calls vendor adapters or XSOAR directly.

Outcomes:
  - "executed"         → show success with playbook run ID
  - "pending_approval" → show info banner with request ID
  - AccessDeniedError  → show error (policy or RBAC denial)
  - ActionError        → show error (execution failure)

RBAC is enforced at two levels:
  1. Render-time: panels are hidden when the user lacks the required permission.
  2. Dispatch-time: ActionService re-validates before any vendor call.
"""

import logging

import streamlit as st

from core.action_service import (
    AccessDeniedError, ActionError, ActionOutcome, ActionService,
)
from core.permissions import PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Session helpers
# ---------------------------------------------------------------------------

def _get_action_service() -> ActionService | None:
    """Build an ActionService from the current authenticated session."""
    user = st.session_state.get("user")
    tenant_id = st.session_state.get("tenant_id")
    permissions = st.session_state.get("permissions", set())
    role = st.session_state.get("role", "viewer")
    environment = st.session_state.get("environment", "unknown")

    if not user or not tenant_id:
        st.error("Session not authenticated. Please log in.")
        return None

    return ActionService(
        user=user,
        tenant_id=tenant_id,
        permissions=permissions,
        role=role,
        environment=environment,
        policy=st.session_state.get("_policy_engine"),
        execution=st.session_state.get("_execution_svc"),
    )


def _has_permission(permission: str) -> bool:
    return permission in st.session_state.get("permissions", set())


# ---------------------------------------------------------------------------
# Outcome renderer
# ---------------------------------------------------------------------------

def _render_outcome(outcome: ActionOutcome) -> None:
    if outcome.status == "executed" and outcome.result:
        run_id = outcome.result.playbook_run_id or "—"
        st.success(
            f"Action submitted via **{outcome.result.vendor}**. "
            f"Playbook status: `{outcome.result.status}` · Run ID: `{run_id}`"
        )
    elif outcome.status == "pending_approval":
        st.info(
            f"Action queued for approval. Request ID: `{outcome.request_id}`\n\n"
            f"Reason: {outcome.policy_reason}"
        )


# ---------------------------------------------------------------------------
# Enrich IOC panel
# ---------------------------------------------------------------------------

def render_enrich_ioc_panel() -> None:
    """Enrich IOC — visible to analyst+ (run_hunts permission)."""
    if not _has_permission(PERM_RUN_HUNTS):
        return

    st.subheader("Enrich IOC")
    st.caption("Trigger IOC enrichment via XSOAR playbook (PB - IOC Enrichment).")

    with st.form("enrich_ioc_form", clear_on_submit=True):
        ioc_value = st.text_input(
            "IOC Value",
            placeholder="e.g. 8.8.8.8 or malicious-domain.com",
        )
        ioc_type = st.selectbox("IOC Type", options=["ip", "domain", "url", "hash"])
        submitted = st.form_submit_button("Enrich IOC")

    if submitted:
        ioc_value = (ioc_value or "").strip()
        if not ioc_value:
            st.warning("IOC value is required.")
            return
        svc = _get_action_service()
        if svc is None:
            return
        with st.spinner("Submitting enrichment request..."):
            try:
                outcome = svc.request_action(
                    action="enrich_ioc",
                    target_type=ioc_type,
                    target_value=ioc_value,
                )
                _render_outcome(outcome)
            except AccessDeniedError as exc:
                st.error(str(exc))
            except ActionError as exc:
                st.error(f"Enrichment failed: {exc}")
                logger.warning("enrich_ioc UI error: %s", exc)


# ---------------------------------------------------------------------------
# Block Indicator panel
# ---------------------------------------------------------------------------

def render_block_indicator_panel() -> None:
    """Block Indicator — visible to engineer+ (execute_playbooks permission)."""
    if not _has_permission(PERM_EXECUTE_PLAYBOOKS):
        return

    st.subheader("Block Indicator")
    st.caption("Trigger indicator blocking via XSOAR playbook (PB - Block Indicator).")

    with st.form("block_indicator_form", clear_on_submit=True):
        ioc_value = st.text_input(
            "Indicator Value",
            placeholder="e.g. 203.0.113.5 or evil.example.com",
        )
        ioc_type = st.selectbox("Indicator Type", options=["ip", "domain", "url", "hash"])
        severity = st.selectbox(
            "Severity", options=["unknown", "critical", "high", "medium", "low"]
        )
        submitted = st.form_submit_button("Block Indicator", type="primary")

    if submitted:
        ioc_value = (ioc_value or "").strip()
        if not ioc_value:
            st.warning("Indicator value is required.")
            return
        svc = _get_action_service()
        if svc is None:
            return
        with st.spinner("Submitting block request..."):
            try:
                outcome = svc.request_action(
                    action="block_indicator",
                    target_type=ioc_type,
                    target_value=ioc_value,
                    severity=severity,
                )
                _render_outcome(outcome)
            except AccessDeniedError as exc:
                st.error(str(exc))
            except ActionError as exc:
                st.error(f"Block failed: {exc}")
                logger.warning("block_indicator UI error: %s", exc)


# ---------------------------------------------------------------------------
# Isolate Host panel
# ---------------------------------------------------------------------------

def render_isolate_host_panel() -> None:
    """Isolate Host — visible to engineer+ (execute_playbooks permission)."""
    if not _has_permission(PERM_EXECUTE_PLAYBOOKS):
        return

    st.subheader("Isolate Host")
    st.caption("Trigger host isolation via XSOAR playbook (PB - Isolate Host).")

    with st.form("isolate_host_form", clear_on_submit=True):
        hostname = st.text_input(
            "Hostname",
            placeholder="e.g. WORKSTATION-042 or 10.0.1.55",
        )
        asset_class = st.selectbox(
            "Asset Class",
            options=["unknown", "workstation", "server", "domain_controller"],
        )
        reason = st.text_area(
            "Isolation Reason",
            placeholder="Brief description of why this host is being isolated.",
            height=80,
        )
        submitted = st.form_submit_button("Isolate Host", type="primary")

    if submitted:
        hostname = (hostname or "").strip()
        if not hostname:
            st.warning("Hostname is required.")
            return
        svc = _get_action_service()
        if svc is None:
            return
        with st.spinner("Submitting isolation request..."):
            try:
                outcome = svc.request_action(
                    action="isolate_host",
                    target_type="hostname",
                    target_value=hostname,
                    reason=reason or "",
                    asset_class=asset_class,
                )
                _render_outcome(outcome)
            except AccessDeniedError as exc:
                st.error(str(exc))
            except ActionError as exc:
                st.error(f"Isolation failed: {exc}")
                logger.warning("isolate_host UI error: %s", exc)


# ---------------------------------------------------------------------------
# Composite entry point
# ---------------------------------------------------------------------------

def render_response_actions() -> None:
    """Render all response action panels the current user is permitted to see."""
    has_any = _has_permission(PERM_RUN_HUNTS) or _has_permission(PERM_EXECUTE_PLAYBOOKS)
    if not has_any:
        return

    st.divider()
    st.subheader("Response Actions")
    st.caption("Actions are executed via XSOAR playbooks. All submissions are audit-logged.")

    render_enrich_ioc_panel()
    render_block_indicator_panel()
    render_isolate_host_panel()
