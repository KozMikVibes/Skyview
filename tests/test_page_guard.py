from __future__ import annotations

"""Tests for app/utils/page_guard.py.

Covers:
  - _session_identity_intact: all keys present vs missing
  - Happy path: session intact, no role required
  - Happy path: session intact, role met
  - Role denied: user rank below required_role
  - Cold-start recovery: missing identity written to session_state
  - Cold-start failure: context unavailable → error + stop
"""

import sys
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# Module-level import — page_guard is imported once; we patch its `st`
# attribute per test using patch().
# ---------------------------------------------------------------------------

# Ensure auth stubs are in place before the first import of page_guard
_auth_rbac_stub = MagicMock()
_auth_rbac_stub.require_login.return_value = True
_auth_rbac_stub.get_user_context.return_value = None

_tenant_ctx_stub = MagicMock()
_tenant_ctx_stub.get_tenant_context.return_value = None

sys.modules.setdefault("auth.auth_rbac", _auth_rbac_stub)
sys.modules.setdefault("auth.tenant_context", _tenant_ctx_stub)
sys.modules.setdefault("streamlit", MagicMock())

import app.utils.page_guard as pg  # noqa: E402  (after stubs)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_st(session: dict | None = None) -> MagicMock:
    """Return a minimal streamlit mock with a real dict as session_state."""
    m = MagicMock()
    m.session_state = session if session is not None else {}
    return m


def _full_session(**overrides) -> dict:
    base = {
        "user": "u@test.com",
        "tenant_id": "t1",
        "role": "analyst",
        "permissions": {"view_dashboard"},
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# _session_identity_intact
# ---------------------------------------------------------------------------

def test_session_identity_intact_all_keys_present():
    st = _make_st(_full_session())
    with patch.object(pg, "st", st):
        assert pg._session_identity_intact() is True


def test_session_identity_intact_missing_permissions():
    session = {k: v for k, v in _full_session().items() if k != "permissions"}
    st = _make_st(session)
    with patch.object(pg, "st", st):
        assert pg._session_identity_intact() is False


def test_session_identity_intact_empty_session():
    st = _make_st({})
    with patch.object(pg, "st", st):
        assert pg._session_identity_intact() is False


# ---------------------------------------------------------------------------
# Happy path — session intact, no role required
# ---------------------------------------------------------------------------

def test_enforce_page_auth_passes_when_session_intact_no_role():
    st = _make_st(_full_session())
    auth_rbac = MagicMock()
    auth_rbac.require_login.return_value = True

    with patch.object(pg, "st", st), patch.object(pg, "require_login", auth_rbac.require_login):
        pg.enforce_page_auth()

    st.stop.assert_not_called()
    st.error.assert_not_called()


# ---------------------------------------------------------------------------
# Happy path — session intact, role met
# ---------------------------------------------------------------------------

def test_enforce_page_auth_passes_when_role_met():
    st = _make_st(_full_session(role="engineer"))
    with patch.object(pg, "st", st), patch.object(pg, "require_login", MagicMock(return_value=True)):
        pg.enforce_page_auth(required_role="analyst")

    st.stop.assert_not_called()
    st.error.assert_not_called()


def test_enforce_page_auth_passes_exact_role_match():
    st = _make_st(_full_session(role="engineer"))
    with patch.object(pg, "st", st), patch.object(pg, "require_login", MagicMock(return_value=True)):
        pg.enforce_page_auth(required_role="engineer")

    st.stop.assert_not_called()


# ---------------------------------------------------------------------------
# Role denied
# ---------------------------------------------------------------------------

def test_enforce_page_auth_stops_when_role_insufficient():
    st = _make_st(_full_session(role="analyst"))
    with patch.object(pg, "st", st), patch.object(pg, "require_login", MagicMock(return_value=True)):
        pg.enforce_page_auth(required_role="engineer")

    st.error.assert_called_once()
    assert "engineer" in st.error.call_args[0][0]
    st.stop.assert_called_once()


def test_enforce_page_auth_viewer_denied_analyst_page():
    st = _make_st(_full_session(role="viewer"))
    with patch.object(pg, "st", st), patch.object(pg, "require_login", MagicMock(return_value=True)):
        pg.enforce_page_auth(required_role="analyst")

    st.stop.assert_called_once()


def test_enforce_page_auth_unknown_role_treated_as_lowest():
    """An unrecognised role string should rank below all known roles."""
    st = _make_st(_full_session(role="superuser_unknown"))
    with patch.object(pg, "st", st), patch.object(pg, "require_login", MagicMock(return_value=True)):
        pg.enforce_page_auth(required_role="viewer")

    st.stop.assert_called_once()


# ---------------------------------------------------------------------------
# Cold-start recovery — writes resolved identity to session_state
# ---------------------------------------------------------------------------

def test_cold_start_writes_identity_to_session_state():
    """After cold-start recovery, session_state must contain the resolved identity."""
    user_ctx = {
        "email": "analyst@test.com",
        "name": "Analyst",
        "role": "analyst",
        "permissions": {"view_dashboard", "run_hunts"},
    }
    tenant_ctx = {"tenant_id": "tenant_a", "tier": "2", "environment": "prod"}

    st = _make_st({})  # empty session — cold start
    auth_rbac = MagicMock()
    auth_rbac.require_login.return_value = True
    auth_rbac.get_user_context.return_value = user_ctx

    tenant_mod = MagicMock()
    tenant_mod.get_tenant_context.return_value = tenant_ctx

    with (
        patch.object(pg, "st", st),
        patch.object(pg, "require_login", auth_rbac.require_login),
        patch.object(pg, "get_user_context", auth_rbac.get_user_context),
        patch.object(pg, "get_tenant_context", tenant_mod.get_tenant_context),
    ):
        pg.enforce_page_auth()

    assert st.session_state["user"] == "analyst@test.com"
    assert st.session_state["role"] == "analyst"
    assert st.session_state["tenant_id"] == "tenant_a"
    assert "view_dashboard" in st.session_state["permissions"]
    tenant_mod.get_tenant_context.assert_called_once_with("analyst@test.com")
    st.stop.assert_not_called()


def test_cold_start_role_check_uses_resolved_role():
    """After cold-start recovery, the role check must use the resolved role, not 'viewer'."""
    user_ctx = {
        "email": "eng@test.com",
        "name": "Engineer",
        "role": "engineer",
        "permissions": {"view_dashboard", "execute_playbooks"},
    }
    tenant_ctx = {"tenant_id": "tenant_b", "tier": "1", "environment": "prod"}

    st = _make_st({})
    auth_rbac = MagicMock()
    auth_rbac.require_login.return_value = True
    auth_rbac.get_user_context.return_value = user_ctx

    tenant_mod = MagicMock()
    tenant_mod.get_tenant_context.return_value = tenant_ctx

    with (
        patch.object(pg, "st", st),
        patch.object(pg, "require_login", auth_rbac.require_login),
        patch.object(pg, "get_user_context", auth_rbac.get_user_context),
        patch.object(pg, "get_tenant_context", tenant_mod.get_tenant_context),
    ):
        pg.enforce_page_auth(required_role="engineer")

    st.stop.assert_not_called()
    st.error.assert_not_called()


# ---------------------------------------------------------------------------
# Cold-start failure — context unavailable
# ---------------------------------------------------------------------------

def test_cold_start_stops_when_get_user_context_raises():
    """If get_user_context raises, enforce_page_auth must stop the page."""
    st = _make_st({})
    auth_rbac = MagicMock()
    auth_rbac.require_login.return_value = True
    auth_rbac.get_user_context.side_effect = RuntimeError("auth service down")

    with (
        patch.object(pg, "st", st),
        patch.object(pg, "require_login", auth_rbac.require_login),
        patch.object(pg, "get_user_context", auth_rbac.get_user_context),
    ):
        pg.enforce_page_auth()

    st.error.assert_called_once()
    st.stop.assert_called_once()


def test_cold_start_stops_when_tenant_ctx_returns_none():
    """If tenant context returns None, enforce_page_auth must stop the page."""
    user_ctx = {"email": "u@test.com", "role": "analyst", "permissions": set()}

    st = _make_st({})
    auth_rbac = MagicMock()
    auth_rbac.require_login.return_value = True
    auth_rbac.get_user_context.return_value = user_ctx

    tenant_mod = MagicMock()
    tenant_mod.get_tenant_context.return_value = None

    with (
        patch.object(pg, "st", st),
        patch.object(pg, "require_login", auth_rbac.require_login),
        patch.object(pg, "get_user_context", auth_rbac.get_user_context),
        patch.object(pg, "get_tenant_context", tenant_mod.get_tenant_context),
    ):
        pg.enforce_page_auth()

    st.error.assert_called_once()
    st.stop.assert_called_once()
