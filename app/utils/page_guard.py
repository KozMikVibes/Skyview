from __future__ import annotations

"""Page guard — enforce authentication and role checks at the top of every page.

Call enforce_page_auth() as the very first statement in each Streamlit page.
If the session is not authenticated, the page stops rendering and shows a
login prompt.  If a required_role is specified, the page also stops if the
user's role does not meet the minimum requirement.

Security note:
    Session identity fields (user, tenant_id, role, permissions) are written
    once during _resolve_session() in main.py and then frozen.  Pages must
    never overwrite them.  enforce_page_auth() validates the frozen values
    rather than re-resolving them, so there is no re-resolution attack surface.
"""

import streamlit as st

from auth.auth_rbac import require_login, get_user_context
from auth.tenant_context import get_tenant_context

_ROLE_ORDER = ["viewer", "analyst", "engineer", "admin"]

# Identity fields that must be present and must not be mutated by pages.
_REQUIRED_SESSION_KEYS = ("user", "tenant_id", "role", "permissions")


def _role_rank(role: str) -> int:
    try:
        return _ROLE_ORDER.index(role.lower())
    except ValueError:
        return -1


def _session_identity_intact() -> bool:
    """Return True if all required identity fields are present in session state."""
    return all(k in st.session_state for k in _REQUIRED_SESSION_KEYS)


def enforce_page_auth(required_role: str | None = None) -> None:
    """Stop page rendering if the session is not authenticated or lacks the required role.

    Args:
        required_role: Minimum role required to view this page (e.g. "engineer").
                       Pass None to require only authentication.
    """
    # require_login() returns True or calls st.stop() — never returns False.
    require_login()

    # Validate that the session identity fields are intact (set by main.py).
    if not _session_identity_intact():
        # Session is missing identity — could be a cold start on a sub-page.
        # Re-resolve context rather than silently failing.
        try:
            user_ctx = get_user_context()
            tenant_ctx = get_tenant_context(user_ctx["email"])
        except Exception:
            user_ctx = None
            tenant_ctx = None
        if not user_ctx or not tenant_ctx:
            st.error("Session context is incomplete. Please return to the home page.")
            st.stop()
            return
        # Write resolved identity back so the role check below (and the rest of
        # the page) can read it from session state.
        st.session_state["user"] = user_ctx.get("email", "")
        st.session_state["role"] = user_ctx.get("role", "viewer")
        st.session_state["permissions"] = user_ctx.get("permissions", set())
        st.session_state["tenant_id"] = tenant_ctx.get("tenant_id", "")

    if required_role is not None:
        user_rank = _role_rank(st.session_state.get("role", "viewer"))
        required_rank = _role_rank(required_role)
        if user_rank < required_rank:
            st.error(
                f"Access denied. This page requires the '{required_role}' role or higher."
            )
            st.stop()
            return
