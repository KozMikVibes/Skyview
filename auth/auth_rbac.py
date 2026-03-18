"""RBAC helpers — role resolution, permission enforcement, user context.

WHY AUTH MUST EXECUTE BEFORE RENDERING:
  Streamlit reruns the entire script on every interaction.  If the auth gate
  is not the very first thing that runs, a partially-rendered page can leak
  restricted UI elements to unauthenticated or under-privileged users before
  st.stop() is called.  The pattern here is: authenticate → resolve role →
  build context → then render.  Nothing renders before this sequence completes.

WHY RBAC AND TENANT MAPPING ARE SEPARATE MODULES:
  Role assignment (who can do what) and tenant binding (which data they see)
  are orthogonal concerns.  A user's role can change without changing their
  tenant, and vice versa.  Keeping them separate makes each independently
  testable, auditable, and replaceable.  auth_rbac.py owns "what can this
  user do?"; tenant_context.py owns "which tenant's data do they see?".

Secrets structure expected in .streamlit/secrets.toml:

    [authz]
    default_role = "viewer"

    [authz.role_map]
    "analyst@clienta.com" = "analyst"
    "engineer@clienta.com" = "engineer"
    "admin@clienta.com" = "admin"

Role hierarchy (lowest → highest):
    viewer < analyst < engineer < admin
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TypedDict

import streamlit as st

from core.permissions import ROLE_PERMISSIONS, VALID_ROLES, permissions_for_role

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Role hierarchy — used for require_role() comparisons
# ---------------------------------------------------------------------------
_ROLE_RANK: dict[str, int] = {
    "viewer":   0,
    "analyst":  1,
    "engineer": 2,
    "admin":    3,
}

_DEFAULT_FALLBACK_ROLE = "viewer"


# ---------------------------------------------------------------------------
# User context type
# ---------------------------------------------------------------------------

class UserContext(TypedDict):
    """Resolved user context — the single source of truth for identity in the app."""
    email: str
    name: str
    role: str
    permissions: frozenset[str]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _load_role_map() -> dict[str, str]:
    """Load email → role mapping from st.secrets["authz"]["role_map"].

    Returns an empty dict if the section is absent (default_role will apply).
    """
    try:
        return {
            _normalize_email(k): str(v)
            for k, v in st.secrets.get("authz", {}).get("role_map", {}).items()
        }
    except Exception as exc:
        logger.warning("Failed to load authz.role_map from secrets: %s", exc)
        return {}


def _load_default_role() -> str:
    """Load the default role from st.secrets["authz"]["default_role"].

    Falls back to "viewer" if absent.
    """
    try:
        role = str(st.secrets.get("authz", {}).get("default_role", _DEFAULT_FALLBACK_ROLE))
    except Exception:
        role = _DEFAULT_FALLBACK_ROLE

    if role not in VALID_ROLES:
        raise ValueError(
            f"authz.default_role is set to {role!r} which is not a valid role. "
            f"Valid roles: {sorted(VALID_ROLES)}"
        )
    return role


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_authenticated() -> bool:
    """Return True if Streamlit has a logged-in user via st.user."""
    try:
        return bool(getattr(st, "user", None) and st.user.is_logged_in)
    except Exception:
        return False


def require_login() -> bool:
    """Enforce authentication.  Stops execution if the user is not logged in.

    Must be called at the very top of every page before any rendering.
    Uses st.login() / st.logout() (Streamlit ≥ 1.41 native auth).
    Falls back gracefully when native auth is not configured (dev mode).

    Returns:
        True if the user is authenticated (or dev/mock mode is active).
        Never returns False — calls st.stop() instead.
    """
    if is_authenticated():
        return True

    # Demo password gate: if the user passed the password gate in main.py, skip OIDC.
    if st.session_state.get("_demo_authenticated"):
        return True

    # Dev/mock mode: session was pre-populated by main.py — treat as authenticated.
    if "user" in st.session_state and st.session_state.get("_session_resolved"):
        return True

    # Show login prompt and stop — nothing else renders.
    st.title("🛡️ Skyview")
    st.info("Please log in to access the dashboard.")
    if st.button("Log in"):
        st.login()
    st.stop()
    return False  # unreachable, satisfies type checker


def get_current_user() -> object | None:
    """Return the raw st.user object, or None if not authenticated."""
    try:
        return st.user if is_authenticated() else None
    except Exception:
        return None


def get_user_role(email: str) -> str:
    """Resolve the role for a given email address.

    Resolution order:
      1. authz.role_map[email] — explicit per-user assignment
      2. authz.default_role    — tenant/org default
      3. "viewer"              — hard fallback (fail-safe)

    Raises ValueError if the resolved role is not in VALID_ROLES.
    This is intentional — a misconfigured role must be caught at startup,
    not silently granted viewer access to a user who should be an admin.
    """
    normalized = _normalize_email(email)
    role_map = _load_role_map()
    default_role = _load_default_role()

    role = role_map.get(normalized, default_role)

    if role not in VALID_ROLES:
        raise ValueError(
            f"Role {role!r} resolved for {email!r} is not valid. "
            f"Valid roles: {sorted(VALID_ROLES)}"
        )
    return role


def require_role(required_role: str) -> None:
    """Stop execution if the current user's role is below required_role.

    Uses the role hierarchy: viewer < analyst < engineer < admin.
    Must be called after require_login() and get_user_context().

    Args:
        required_role: Minimum role required to proceed.

    Raises:
        ValueError: If required_role is not a valid role string.
    """
    if required_role not in _ROLE_RANK:
        raise ValueError(
            f"require_role() called with invalid role {required_role!r}. "
            f"Valid roles: {sorted(_ROLE_RANK)}"
        )

    current_role = st.session_state.get("role", "viewer")
    current_rank = _ROLE_RANK.get(current_role, 0)
    required_rank = _ROLE_RANK[required_role]

    if current_rank < required_rank:
        st.error(
            f"Access denied. This page requires the **{required_role}** role or higher. "
            f"Your current role is **{current_role}**."
        )
        st.stop()


def get_user_context() -> UserContext:
    """Build and return the UserContext for the currently authenticated user.

    Reads identity from st.user (Streamlit native auth).
    Falls back to session_state for dev/mock mode.

    Populates st.session_state with user, role, and permissions so the rest
    of the app can read them without re-resolving.

    Returns:
        UserContext with email, name, role, and permissions.

    Raises:
        RuntimeError: If called before require_login() (no authenticated user).
    """
    # Return cached context if already resolved this session
    if st.session_state.get("_user_context_resolved"):
        return UserContext(
            email=st.session_state["user"],
            name=st.session_state.get("user_name", st.session_state["user"]),
            role=st.session_state["role"],
            permissions=st.session_state["permissions"],
        )

    # Resolve from st.user (native auth) or session_state (dev stub)
    if is_authenticated():
        try:
            email = _normalize_email(st.user.email or "")
            name = getattr(st.user, "name", email) or email
        except Exception as exc:
            raise RuntimeError(f"Failed to read user identity from st.user: {exc}") from exc
    elif "user" in st.session_state:
        # Dev/mock mode — session pre-populated by dev stub in main.py
        email = _normalize_email(st.session_state["user"])
        name = st.session_state.get("user_name", email)
    else:
        raise RuntimeError(
            "get_user_context() called before authentication. "
            "Call require_login() first."
        )

    role = get_user_role(email)
    permissions = permissions_for_role(role)

    # Populate session state — single source of truth for the rest of the app
    st.session_state["user"] = email
    st.session_state["user_name"] = name
    st.session_state["role"] = role
    st.session_state["permissions"] = set(permissions)
    st.session_state["_user_context_resolved"] = True

    logger.info("auth:user_context_resolved email=%s role=%s", email, role)

    return UserContext(email=email, name=name, role=role, permissions=permissions)
