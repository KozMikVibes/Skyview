from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

import pandas as pd
import streamlit as st

from app.components.charts import render_chart
from app.components.freshness_banner import render_freshness_banner
from app.components.simulation_panel import render_simulation_banner, render_simulation_panel
from app.components.global_filters import render_global_filters
from app.components.navigation_hints import render_related_views, render_upstream_dependency
from app.components.state_views import render_empty_state, render_error_state
from app.utils.config import CACHE_TTL_SECONDS, USE_MOCK_DATA
from app.utils.debug import render_debug_panel
from app.components.page_shell import render_page_shell
from app.utils.source_mapper import all_known_sources, normalize_source
from integrations.mock_data import get_mock_indicators
from integrations.opencti_client import OpenCTIClient
from services.intel_service import (
    latest_reports,
    normalize_indicators,
    source_counts,
    top_actors,
    top_campaigns,
)

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_indicators(tenant_id: str) -> tuple[pd.DataFrame, list[str]]:
    """Load and normalize threat indicators.

    Returns (indicators_df, error_messages).
    """
    errors: list[str] = []
    indicators_df: pd.DataFrame = pd.DataFrame()

    if USE_MOCK_DATA:
        try:
            indicators_df = normalize_indicators(get_mock_indicators())
        except Exception as exc:
            logger.error("Failed to load mock indicators: %s", exc)
            errors.append("Failed to load mock indicator data.")
        return indicators_df, errors

    try:
        indicators_df = normalize_indicators(OpenCTIClient(tenant_id=tenant_id).get_indicators(first=200))
    except Exception as exc:
        logger.error("Failed to load indicators: %s", exc)
        errors.append("Threat intelligence data unavailable.")

    return indicators_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

st.title("Threat Intelligence")

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

filters = render_global_filters(
    keys=["source_system", "time_range", "search"],
    source_options=all_known_sources(),
)

tenant_id = st.session_state.get("tenant_id", "")
indicators_df, load_errors = load_indicators(tenant_id)

for msg in load_errors:
    render_error_state(msg)

# Normalize source column for consistent display
if not indicators_df.empty and "sources" in indicators_df.columns:
    indicators_df = indicators_df.copy()
    indicators_df["sources"] = indicators_df["sources"].apply(
        lambda v: [normalize_source(s) for s in v] if isinstance(v, list) else v
    )

# Apply search filter
search: str = filters.get("search", "")  # type: ignore[assignment]
if search and not indicators_df.empty and "name" in indicators_df.columns:
    mask = indicators_df["name"].astype(str).str.contains(search, case=False, na=False)
    indicators_df = indicators_df[mask]

render_debug_panel("Indicators", indicators_df)

st.subheader("Indicators Table")
if indicators_df.empty:
    render_empty_state("No indicators match the current filters.")
else:
    display_cols = [
        c for c in [
            "name", "observable_value", "confidence", "x_opencti_score",
            "threat_actors", "campaigns", "sources", "mitre_techniques", "created_at",
        ] if c in indicators_df.columns
    ]
    st.dataframe(indicators_df[display_cols], use_container_width=True)

col1, col2 = st.columns(2)

with col1:
    st.subheader("Actor View")
    actors_df = top_actors(indicators_df, n=10)
    render_chart(actors_df, "threat_actors", "count", "Top Threat Actors")

    st.subheader("Latest Reports")
    reports_df = latest_reports(indicators_df, n=10)
    if reports_df.empty:
        render_empty_state("No reports available.")
    else:
        st.dataframe(reports_df, use_container_width=True)

with col2:
    st.subheader("Campaign View")
    campaigns_df = top_campaigns(indicators_df, n=10)
    render_chart(campaigns_df, "campaigns", "count", "Top Campaigns")

    st.subheader("Source Counts")
    sources_df = source_counts(indicators_df)
    render_chart(sources_df, "sources", "count", "Intel Source Counts")

render_upstream_dependency()
render_related_views([
    ("MITRE Coverage", "4_MITRE_Coverage"),
    ("Hunt Operations", "5_Hunt_Operations"),
])
