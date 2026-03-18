from __future__ import annotations

"""Unit tests for app/components/global_filters.py.

These tests exercise the filter logic without a live Streamlit runtime by
patching st.session_state and the sidebar widget calls.
"""

from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_session_state() -> dict:
    """Return a plain dict that mimics st.session_state for testing."""
    return {}


# ---------------------------------------------------------------------------
# Module-level import check
# ---------------------------------------------------------------------------

def test_global_filters_importable() -> None:
    from app.components import global_filters  # noqa: F401


def test_get_filter_importable() -> None:
    from app.components.global_filters import get_filter  # noqa: F401
    assert callable(get_filter)


def test_render_global_filters_importable() -> None:
    from app.components.global_filters import render_global_filters  # noqa: F401
    assert callable(render_global_filters)


# ---------------------------------------------------------------------------
# Default values
# ---------------------------------------------------------------------------

def test_defaults_are_defined() -> None:
    """_DEFAULTS must cover all known filter keys."""
    import app.components.global_filters as gf

    assert "source_system" in gf._DEFAULTS
    assert "time_range" in gf._DEFAULTS
    assert "severity" in gf._DEFAULTS
    assert "search" in gf._DEFAULTS


def test_default_time_range_is_24h() -> None:
    import app.components.global_filters as gf

    assert gf._DEFAULTS["time_range"] == "24h"


def test_default_severity_is_empty_list() -> None:
    import app.components.global_filters as gf

    assert gf._DEFAULTS["severity"] == []


def test_default_source_system_is_empty_list() -> None:
    import app.components.global_filters as gf

    assert gf._DEFAULTS["source_system"] == []


def test_default_search_is_empty_string() -> None:
    import app.components.global_filters as gf

    assert gf._DEFAULTS["search"] == ""


# ---------------------------------------------------------------------------
# _key helper
# ---------------------------------------------------------------------------

def test_key_adds_prefix() -> None:
    import app.components.global_filters as gf

    assert gf._key("time_range") == f"{gf._PREFIX}time_range"
    assert gf._key("severity") == f"{gf._PREFIX}severity"


# ---------------------------------------------------------------------------
# _init_defaults
# ---------------------------------------------------------------------------

def test_init_defaults_seeds_missing_keys() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {}
    with patch.object(gf.st, "session_state", fake_state):
        gf._init_defaults(["time_range", "severity"])

    assert gf._key("time_range") in fake_state
    assert fake_state[gf._key("time_range")] == "24h"
    assert fake_state[gf._key("severity")] == []


def test_init_defaults_does_not_overwrite_existing() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {gf._key("time_range"): "7d"}
    with patch.object(gf.st, "session_state", fake_state):
        gf._init_defaults(["time_range"])

    assert fake_state[gf._key("time_range")] == "7d"


# ---------------------------------------------------------------------------
# _reset
# ---------------------------------------------------------------------------

def test_reset_restores_defaults() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {
        gf._key("time_range"): "7d",
        gf._key("severity"): ["critical"],
        gf._key("search"): "malware",
    }
    with patch.object(gf.st, "session_state", fake_state):
        gf._reset(["time_range", "severity", "search"])

    assert fake_state[gf._key("time_range")] == "24h"
    assert fake_state[gf._key("severity")] == []
    assert fake_state[gf._key("search")] == ""


def test_reset_only_affects_requested_keys() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {
        gf._key("time_range"): "7d",
        gf._key("severity"): ["high"],
    }
    with patch.object(gf.st, "session_state", fake_state):
        gf._reset(["time_range"])

    assert fake_state[gf._key("time_range")] == "24h"
    assert fake_state[gf._key("severity")] == ["high"]  # untouched


# ---------------------------------------------------------------------------
# get_filter
# ---------------------------------------------------------------------------

def test_get_filter_returns_session_state_value() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {gf._key("search"): "apt29"}
    with patch.object(gf.st, "session_state", fake_state):
        result = gf.get_filter("search")

    assert result == "apt29"


def test_get_filter_returns_default_when_missing() -> None:
    import app.components.global_filters as gf

    fake_state: dict = {}
    with patch.object(gf.st, "session_state", fake_state):
        result = gf.get_filter("time_range")

    assert result == "24h"


# ---------------------------------------------------------------------------
# render_global_filters — smoke test (mocked sidebar)
# ---------------------------------------------------------------------------

def test_render_global_filters_returns_dict() -> None:
    """render_global_filters must return a dict with all requested keys."""
    import app.components.global_filters as gf

    fake_state: dict = {}

    mock_sidebar = MagicMock()
    mock_sidebar.__enter__ = MagicMock(return_value=mock_sidebar)
    mock_sidebar.__exit__ = MagicMock(return_value=False)
    mock_sidebar.selectbox = MagicMock(return_value="24h")
    mock_sidebar.multiselect = MagicMock(return_value=[])
    mock_sidebar.text_input = MagicMock(return_value="")
    mock_sidebar.button = MagicMock(return_value=False)

    with (
        patch.object(gf.st, "session_state", fake_state),
        patch.object(gf.st, "sidebar", mock_sidebar),
    ):
        result = gf.render_global_filters(keys=["time_range", "severity", "search"])

    assert isinstance(result, dict)


def test_render_global_filters_all_keys_present() -> None:
    """All requested keys must appear in the returned dict."""
    import app.components.global_filters as gf

    fake_state: dict = {}
    requested = ["time_range", "severity", "search", "source_system"]

    mock_sidebar = MagicMock()
    mock_sidebar.__enter__ = MagicMock(return_value=mock_sidebar)
    mock_sidebar.__exit__ = MagicMock(return_value=False)
    mock_sidebar.selectbox = MagicMock(return_value="24h")
    mock_sidebar.multiselect = MagicMock(return_value=[])
    mock_sidebar.text_input = MagicMock(return_value="")
    mock_sidebar.button = MagicMock(return_value=False)

    with (
        patch.object(gf.st, "session_state", fake_state),
        patch.object(gf.st, "sidebar", mock_sidebar),
    ):
        result = gf.render_global_filters(keys=requested, source_options=["OpenCTI", "XSOAR"])

    for k in requested:
        assert k in result, f"Key '{k}' missing from render_global_filters result"
