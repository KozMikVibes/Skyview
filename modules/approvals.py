from __future__ import annotations

"""Approval Queue module — Streamlit UI for reviewing pending action requests.

Visible to: engineer, admin (PERM_APPROVE_ACTIONS).
Hidden entirely for viewer and analyst roles.

Workflow:
  1. Engineer opens the Approval Queue page.
  2. Pending requests for their tenant are listed.
  3. Engineer clicks Approve → ActionService.approve_request() → status: approved.
  4. Engineer clicks Execute → ActionService.execute_approved_request() → dispatched.
  5. Engineer clicks Reject → ActionService.reject_request() → status: rejected.

Tenant isolation:
  All requests are fetched with the tenant_id from st.session_state.
  An engineer cannot see or act on requests from other tenants.
"""

import logging

import streamlit as st

import core.approval_workflow as aw
from core.action_service import AccessDeniedError, ActionError, ActionService
from core.permissions import PERM_APPROVE_ACTIONS

logger = logging.getLogger(__name__)

_STATUS_COLORS = {
    "pending":  "🟡",
    "approved": "🟢",
    "rejected": "🔴",
    "executed": "✅",
    "expired":  "⚫",
}


def _get_action_service() -> ActionService | None:
    user = st.session_state.get("user")
    tenant_id = st.session_state.get("tenant_id")
    permissions = st.session_state.get("permissions", set())
    role = st.session_state.get("role", "viewer")
    environment = st.session_state.get("environment", "unknown")
    if not user or not tenant_id:
        st.error("Session not authenticated.")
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


def _has_approve_permission() -> bool:
    return PERM_APPROVE_ACTIONS in st.session_state.get("permissions", set())


def _render_request_row(req: aw.ApprovalRequest, svc: ActionService) -> None:
    """Render a single approval request with action buttons."""
    icon = _STATUS_COLORS.get(req.status, "⚪")
    with st.expander(
        f"{icon} `{req.action}` · `{req.target_value}` · {req.status.upper()} "
        f"· {req.created_at[:19]}",
        expanded=(req.status == "pending"),
    ):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown(f"**Action:** `{req.action}`")
            st.markdown(f"**Target:** `{req.target_value}` ({req.target_type})")
            st.markdown(f"**Requested by:** {req.requested_by}")
            st.markdown(f"**Environment:** {req.environment}")
            st.markdown(f"**Asset class:** {req.asset_class}")
        with col2:
            st.markdown(f"**Policy:** `{req.matched_policy}`")
            st.markdown(f"**Reason:** {req.policy_reason}")
            if req.resolved_by:
                st.markdown(f"**Resolved by:** {req.resolved_by}")
            if req.resolution_note:
                st.markdown(f"**Note:** {req.resolution_note}")

        if req.status == "pending":
            note = st.text_input(
                "Approval / rejection note",
                key=f"note_{req.request_id}",
                placeholder="Optional note",
            )
            btn_col1, btn_col2 = st.columns(2)
            with btn_col1:
                if st.button("✅ Approve", key=f"approve_{req.request_id}", type="primary"):
                    try:
                        svc.approve_request(req.request_id, note=note)
                        st.success(f"Request `{req.request_id[:8]}…` approved.")
                        st.rerun()
                    except (AccessDeniedError, ActionError) as exc:
                        st.error(str(exc))
            with btn_col2:
                if st.button("❌ Reject", key=f"reject_{req.request_id}"):
                    try:
                        svc.reject_request(req.request_id, note=note)
                        st.warning(f"Request `{req.request_id[:8]}…` rejected.")
                        st.rerun()
                    except (AccessDeniedError, ActionError) as exc:
                        st.error(str(exc))

        elif req.status == "approved":
            st.info("This request has been approved and is ready to execute.")
            if st.button("▶ Execute Now", key=f"execute_{req.request_id}", type="primary"):
                with st.spinner("Executing action..."):
                    try:
                        outcome = svc.execute_approved_request(req.request_id)
                        if outcome.result:
                            st.success(
                                f"Executed via **{outcome.result.vendor}**. "
                                f"Status: `{outcome.result.status}` · "
                                f"Run ID: `{outcome.result.playbook_run_id or '—'}`"
                            )
                        st.rerun()
                    except (AccessDeniedError, ActionError) as exc:
                        st.error(str(exc))


def render_approval_queue() -> None:
    """Render the full approval queue page.

    Call this from the Approvals page.  Hidden for non-approvers.
    """
    if not _has_approve_permission():
        st.warning("You do not have permission to view the approval queue.")
        return

    tenant_id = st.session_state.get("tenant_id", "")

    st.subheader("Approval Queue")
    st.caption(
        "Review and act on pending response action requests for your tenant. "
        "All approvals and rejections are audit-logged."
    )

    # Expire stale requests silently
    try:
        expired = aw.expire_stale_requests(tenant_id)
        if expired:
            st.caption(f"ℹ️ {expired} stale request(s) auto-expired.")
    except Exception as exc:
        logger.warning("expire_stale_requests failed: %s", exc)

    # Status filter
    status_filter = st.selectbox(
        "Filter by status",
        options=["pending", "approved", "rejected", "executed", "expired", "all"],
        index=0,
    )
    filter_arg = None if status_filter == "all" else status_filter

    requests = aw.list_requests(tenant_id, status_filter=filter_arg)

    if not requests:
        st.info(f"No {status_filter} requests found for your tenant.")
        return

    svc = _get_action_service()
    if svc is None:
        return

    for req in requests:
        _render_request_row(req, svc)
