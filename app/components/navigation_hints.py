from __future__ import annotations

import streamlit as st


def render_upstream_dependency(label: str = "Automation Health", page: str = "6_Automation_Health") -> None:
    """Render a small upstream dependency notice linking to the health page.

    Args:
        label: Display name for the upstream page.
        page:  Streamlit page filename (without .py) used in the help text.
    """
    st.divider()
    st.caption(
        f"📡 **Upstream dependency:** Data freshness for this page is tracked on the "
        f"[{label}](/{page}) page."
    )


def render_related_views(links: list[tuple[str, str]]) -> None:
    """Render a 'Related Views' section with page links.

    Args:
        links: List of (label, page) tuples, e.g.
               [("MITRE Coverage", "4_MITRE_Coverage"), ("Hunt Operations", "5_Hunt_Operations")]
    """
    if not links:
        return
    parts = " · ".join(
        f"[{label}](/{page})" for label, page in links
    )
    st.caption(f"🔗 **Related views:** {parts}")
