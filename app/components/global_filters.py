from __future__ import annotations

import streamlit as st

# ---------------------------------------------------------------------------
# Session-state key prefix — avoids collisions with other state keys.
# ---------------------------------------------------------------------------
_PREFIX = "gf_"

# ---------------------------------------------------------------------------
# Default values for each filter key.
# ---------------------------------------------------------------------------
_DEFAULTS: dict[str, object] = {
    "source_system": [],
    "time_range": "24h",
    "severity": [],
    "search": "",
}

_TIME_RANGE_OPTIONS = ["1h", "6h", "24h", "7d"]
_SEVERITY_OPTIONS = ["low", "medium", "high", "critical"]


def _key(name: str) -> str:
    return f"{_PREFIX}{name}"


def _init_defaults(keys: list[str]) -> None:
    """Seed session_state with defaults for any uninitialised filter keys."""
    for k in keys:
        sk = _key(k)
        if sk not in st.session_state:
            st.session_state[sk] = _DEFAULTS.get(k, None)


def _reset(keys: list[str]) -> None:
    """Reset all requested filter keys to their defaults."""
    for k in keys:
        st.session_state[_key(k)] = _DEFAULTS.get(k, None)


def render_global_filters(
    keys: list[str],
    source_options: list[str] | None = None,
) -> dict[str, object]:
    """Render sidebar filters for the given keys and return current values.

    Args:
        keys: Subset of ["source_system", "time_range", "severity", "search"]
              to render on this page.
        source_options: Available source system names. If None, an empty
                        multi-select is shown (populated once data loads).

    Returns:
        Dict mapping each requested key to its current value.
    """
    _init_defaults(keys)

    with st.sidebar:
        st.markdown("### Filters")

        if "time_range" in keys:
            st.session_state[_key("time_range")] = st.selectbox(
                "Time Range",
                options=_TIME_RANGE_OPTIONS,
                index=_TIME_RANGE_OPTIONS.index(
                    st.session_state.get(_key("time_range"), "24h")
                ),
                key=f"{_key('time_range')}_widget",
            )

        if "severity" in keys:
            st.session_state[_key("severity")] = st.multiselect(
                "Severity",
                options=_SEVERITY_OPTIONS,
                default=st.session_state.get(_key("severity"), []),
                key=f"{_key('severity')}_widget",
            )

        if "source_system" in keys:
            opts = source_options or []
            current = [
                v for v in st.session_state.get(_key("source_system"), [])
                if v in opts
            ]
            st.session_state[_key("source_system")] = st.multiselect(
                "Source System",
                options=opts,
                default=current,
                key=f"{_key('source_system')}_widget",
            )

        if "search" in keys:
            st.session_state[_key("search")] = st.text_input(
                "Search",
                value=st.session_state.get(_key("search"), ""),
                placeholder="Filter by name or keyword…",
                key=f"{_key('search')}_widget",
            )

        if st.button("Reset Filters", key=f"{_PREFIX}reset"):
            _reset(keys)
            st.rerun()

    return {k: st.session_state.get(_key(k), _DEFAULTS.get(k)) for k in keys}


def get_filter(key: str) -> object:
    """Read a single filter value from session state without rendering."""
    return st.session_state.get(_key(key), _DEFAULTS.get(key))
