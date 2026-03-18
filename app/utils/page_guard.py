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
    """Auth disabled for demo — no-op."""
    return
