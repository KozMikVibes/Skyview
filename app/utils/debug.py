from __future__ import annotations

import pandas as pd
import streamlit as st

_DEBUG_KEY = "soc_debug_mode"


def is_debug_mode() -> bool:
    """Return True if the sidebar debug toggle is enabled."""
    return bool(st.session_state.get(_DEBUG_KEY, False))


def render_debug_toggle() -> None:
    """Render the debug mode checkbox in the sidebar.

    Call once from app/main.py or from each page's sidebar section.
    Idempotent — safe to call multiple times.
    """
    st.sidebar.checkbox(
        "Debug Mode",
        key=_DEBUG_KEY,
        help="Show raw DataFrames, filter state, and timing information.",
    )


def render_debug_panel(label: str, df: pd.DataFrame) -> None:
    """Render a sidebar expander showing *df* when debug mode is active.

    No-op when debug mode is off or df is empty.
    """
    if not is_debug_mode():
        return
    with st.sidebar.expander(f"🐛 Debug: {label}", expanded=False):
        if df.empty:
            st.caption("(empty DataFrame)")
        else:
            st.caption(f"{len(df)} rows × {len(df.columns)} cols")
            st.dataframe(df, use_container_width=True)
