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

from integrations.mock_data import get_mock_incidents, get_mock_indicators
from integrations.opencti_client import OpenCTIClient
from integrations.xsoar_client import XSOARClient
from services.incident_service import normalize_incidents, closed_incidents
from services.intel_service import normalize_indicators
from services.metrics_service import executive_metrics, executive_rankings

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_data(tenant_id: str) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """Load incidents and indicators for the executive overview.

    Returns (incidents_df, indicators_df, error_messages).
    """
    errors: list[str] = []
    incidents_df: pd.DataFrame = pd.DataFrame()
    indicators_df: pd.DataFrame = pd.DataFrame()

    if USE_MOCK_DATA:
        try:
            indicators_df = normalize_indicators(get_mock_indicators())
            incidents_df = normalize_incidents(get_mock_incidents())
        except Exception as exc:
            logger.error("Failed to load mock executive data: %s", exc)
            errors.append("Failed to load mock data.")
        return incidents_df, indicators_df, errors

    try:
        indicators_df = normalize_indicators(OpenCTIClient(tenant_id=tenant_id).get_indicators(first=100))
    except Exception as exc:
        logger.error("Failed to load indicators: %s", exc)
        errors.append("Threat intelligence data unavailable.")

    try:
        incidents_df = normalize_incidents(XSOARClient(tenant_id=tenant_id).get_incidents(tenant_id=tenant_id, size=100))
    except Exception as exc:
        logger.error("Failed to load incidents: %s", exc)
        errors.append("Incident data unavailable.")

    return incidents_df, indicators_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

filters = render_global_filters(keys=["time_range", "severity"])

tenant_id = st.session_state.get("tenant_id", "")
incidents_df, indicators_df, load_errors = load_data(tenant_id)

for msg in load_errors:
    render_error_state(msg)

render_debug_panel("Incidents", incidents_df)
render_debug_panel("Indicators", indicators_df)

metrics = executive_metrics(incidents_df, indicators_df)
rankings = executive_rankings(incidents_df, indicators_df)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Open Incidents", metrics["open_incidents"])
c2.metric("High / Critical", metrics["high_critical"])
c3.metric("New Indicators", metrics["new_indicators"])
c4.metric("Avg MTTR — closed (min)", metrics["avg_mttr_minutes"])
c5.metric("Avg MTTD (min)", metrics["avg_mttd_minutes"])

left, right = st.columns(2)

with left:
    st.subheader("Top Techniques")
    render_chart(rankings["top_techniques"], "mitre_techniques", "count", "Top MITRE Techniques")

with right:
    st.subheader("Top Actors")
    render_chart(rankings["top_actors"], "threat_actors", "count", "Top Threat Actors")

render_upstream_dependency()
render_related_views([
    ("Threat Intelligence", "2_Threat_Intelligence"),
    ("Incidents & Response", "3_Incidents_Response"),
])
