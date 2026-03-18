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
from app.utils.styling import apply_status_colors
from integrations.mock_data import get_mock_incidents
from integrations.xsoar_client import XSOARClient
from modules.response_actions import render_response_actions
from services.incident_service import (
    avg_mttd,
    avg_mttr,
    closed_incidents,
    format_incident_dates,
    incident_severity_trends,
    incident_status_trends,
    normalize_incidents,
    open_incidents,
    open_incidents_count,
    sort_incidents,
    top_alert_sources,
)

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_incidents(tenant_id: str) -> tuple[pd.DataFrame, list[str]]:
    """Load and normalize incident records.

    Returns (incidents_df, error_messages).
    """
    errors: list[str] = []
    incidents_df: pd.DataFrame = pd.DataFrame()

    if USE_MOCK_DATA:
        try:
            incidents_df = normalize_incidents(get_mock_incidents())
        except Exception as exc:
            logger.error("Failed to load mock incidents: %s", exc)
            errors.append("Failed to load mock incident data.")
        return incidents_df, errors

    try:
        incidents_df = normalize_incidents(XSOARClient(tenant_id=tenant_id).get_incidents(tenant_id=tenant_id, size=200))
    except Exception as exc:
        logger.error("Failed to load incidents: %s", exc)
        errors.append("Incident data unavailable.")

    return incidents_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

st.title("Incidents & Response")

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

filters = render_global_filters(keys=["severity", "time_range", "search"])

tenant_id = st.session_state.get("tenant_id", "")
incidents_df, load_errors = load_incidents(tenant_id)

for msg in load_errors:
    render_error_state(msg)

# Apply severity filter
selected_severities: list[str] = filters.get("severity", [])  # type: ignore[assignment]
if selected_severities and not incidents_df.empty and "severity" in incidents_df.columns:
    incidents_df = incidents_df[
        incidents_df["severity"].str.lower().isin([s.lower() for s in selected_severities])
    ]

# Apply search filter
search: str = filters.get("search", "")  # type: ignore[assignment]
if search and not incidents_df.empty and "name" in incidents_df.columns:
    mask = incidents_df["name"].astype(str).str.contains(search, case=False, na=False)
    incidents_df = incidents_df[mask]

render_debug_panel("Incidents", incidents_df)

# --- KPI row ---
# MTTR is only meaningful over closed incidents; label makes this explicit.
closed_df = closed_incidents(incidents_df)
c1, c2, c3, c4 = st.columns(4)
c1.metric("Open Incidents", open_incidents_count(incidents_df))
c2.metric("High / Critical", sum(
    1 for s in incidents_df.get("severity", pd.Series(dtype=str)).astype(str).str.lower()
    if s in ("high", "critical")
) if not incidents_df.empty else 0)
c3.metric("Avg MTTR — closed (min)", avg_mttr(closed_df))
c4.metric("Avg MTTD (min)", avg_mttd(incidents_df))

st.divider()

# --- Incident table: sorted critical-first, dates formatted ---
st.subheader("Incident Table")
if incidents_df.empty:
    render_empty_state("No incidents match the current filters.")
else:
    display_cols = [
        c for c in [
            "name", "severity", "status", "owner",
            "created", "closed", "mttd_minutes", "mttr_minutes",
            "alert_source", "mitre_techniques",
        ] if c in incidents_df.columns
    ]
    display_df = format_incident_dates(sort_incidents(incidents_df))[display_cols]
    st.dataframe(
        apply_status_colors(display_df, "severity"),
        use_container_width=True,
    )

st.divider()

left, right = st.columns(2)

with left:
    st.subheader("Severity Breakdown")
    sev_df = incident_severity_trends(incidents_df)
    render_chart(sev_df, "severity", "count", "Incident Severity Distribution")

    st.subheader("Top Alert Sources")
    alert_df = top_alert_sources(incidents_df)
    render_chart(alert_df, "alert_source", "count", "Top Alert Sources")

with right:
    st.subheader("Status Breakdown")
    status_df = incident_status_trends(incidents_df)
    render_chart(status_df, "status", "count", "Incident Status Distribution")

render_upstream_dependency()
render_related_views([
    ("MITRE Coverage", "4_MITRE_Coverage"),
    ("Hunt Operations", "5_Hunt_Operations"),
])

render_response_actions()
