from __future__ import annotations

import streamlit as st


def render_empty_state(message: str = "No data available.") -> None:
    """Render a consistent empty-state notice."""
    st.info(f"ℹ️ {message}")


def render_error_state(message: str = "An error occurred loading this data.") -> None:
    """Render a consistent error-state notice."""
    st.error(f"⚠️ {message}")


def render_loading_state(message: str = "Loading data…") -> None:
    """Render a consistent loading notice.

    Intended for use outside a spinner context when a placeholder is needed.
    """
    st.info(f"⏳ {message}")
