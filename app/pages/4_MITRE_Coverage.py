from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

import pandas as pd
import streamlit as st

from app.components.charts import bar_chart, coverage_heatmap, render_chart
from app.components.freshness_banner import render_freshness_banner
from app.components.simulation_panel import render_simulation_banner, render_simulation_panel
from app.components.global_filters import render_global_filters
from app.components.navigation_hints import render_related_views, render_upstream_dependency
from app.components.state_views import render_empty_state, render_error_state
from app.utils.config import CACHE_TTL_SECONDS, USE_MOCK_DATA
from app.utils.debug import render_debug_panel
from app.components.page_shell import render_page_shell
from app.utils.formatting import safe_select
from app.utils.styling import apply_status_colors
from integrations.mock_data import (
    get_mock_detections,
    get_mock_hunts,
    get_mock_incidents,
    get_mock_indicators,
)
from integrations.opencti_client import OpenCTIClient
from integrations.xsoar_client import XSOARClient
from services.hunt_service import normalize_hunts, recommended_hunts
from services.incident_service import normalize_incidents
from services.intel_service import normalize_indicators
from services.mitre_service import (
    COVERAGE_STATUS_COLORS,
    COVERAGE_STATUS_ORDER,
    blind_spots,
    build_coverage_table,
    candidates_from_coverage,
    coverage_heatmap_data,
    coverage_summary,
    top_uncovered_techniques,
)

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_coverage(tenant_id: str) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """Load and aggregate coverage data.

    Returns (coverage_df, hunts_df, error_messages).
    """
    errors: list[str] = []
    indicators_df: pd.DataFrame = pd.DataFrame()
    incidents_df: pd.DataFrame = pd.DataFrame()
    hunts_df: pd.DataFrame = pd.DataFrame()
    detections: list = []

    if USE_MOCK_DATA:
        try:
            indicators_df = normalize_indicators(get_mock_indicators())
            incidents_df = normalize_incidents(get_mock_incidents())
            hunts_df = normalize_hunts(get_mock_hunts())
            detections = get_mock_detections()
        except Exception as exc:
            logger.error("Failed to load mock coverage data: %s", exc)
            errors.append("Failed to load mock data.")
    else:
        try:
            indicators_df = normalize_indicators(
                OpenCTIClient(tenant_id=tenant_id).get_indicators(first=500)
            )
        except Exception as exc:
            logger.error("Failed to load indicators: %s", exc)
            errors.append("Threat intelligence data unavailable.")

        try:
            incidents_df = normalize_incidents(
                XSOARClient(tenant_id=tenant_id).get_incidents(tenant_id=tenant_id, size=500)
            )
        except Exception as exc:
            logger.error("Failed to load incidents: %s", exc)
            errors.append("Incident data unavailable.")

    coverage_df = build_coverage_table(indicators_df, incidents_df, hunts_df, detections)
    return coverage_df, hunts_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

st.title("MITRE ATT&CK Coverage")

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

render_global_filters(keys=["time_range"])

tenant_id = st.session_state.get("tenant_id", "")
coverage_df, hunts_df, load_errors = load_coverage(tenant_id)

for msg in load_errors:
    render_error_state(msg)

if coverage_df.empty:
    render_error_state("No MITRE technique data available. Check your data sources.")
    st.stop()

render_debug_panel("Coverage", coverage_df)

# --- KPI row ---
summary = coverage_summary(coverage_df)
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Techniques", summary["total"])
c2.metric("Detected", summary["Detected"])
c3.metric("Hunted Only", summary["Hunted Only"])
c4.metric("Intel Only", summary["Intel Only"])
c5.metric("Blind Spots", summary["Blind Spot"])

st.divider()

# --- Coverage status distribution chart ---
left, right = st.columns(2)

with left:
    st.subheader("Coverage Distribution")
    dist_df = (
        coverage_df["coverage_status"]
        .value_counts()
        .reindex(COVERAGE_STATUS_ORDER, fill_value=0)
        .rename_axis("coverage_status")
        .reset_index(name="count")
    )
    render_chart(dist_df, "coverage_status", "count", "Techniques by Coverage Status",
                 color_map=COVERAGE_STATUS_COLORS)

with right:
    st.subheader("Top Uncovered Techniques")
    uncovered_df = top_uncovered_techniques(coverage_df, n=10)
    if uncovered_df.empty:
        st.success("All techniques have detection coverage.")
    else:
        render_chart(uncovered_df, "technique_id", "signal", "Uncovered Techniques by Signal")

st.divider()

# --- ATT&CK heatmap ---
st.subheader("ATT&CK Coverage Heatmap")
heatmap_df = coverage_heatmap_data(coverage_df)
heatmap_fig = coverage_heatmap(heatmap_df)
if heatmap_fig:
    st.plotly_chart(heatmap_fig, use_container_width=True)
else:
    render_empty_state("No technique data available for heatmap.")

st.divider()

# --- Full coverage table ---
st.subheader("Coverage Table")

status_filter = st.multiselect(
    "Filter by coverage status",
    options=COVERAGE_STATUS_ORDER,
    default=COVERAGE_STATUS_ORDER,
)

filtered_df = (
    coverage_df[coverage_df["coverage_status"].isin(status_filter)]
    if status_filter
    else coverage_df
)

if filtered_df.empty:
    render_empty_state("No techniques match the selected filters.")
else:
    display_df = safe_select(
        filtered_df.sort_values(["coverage_status", "technique_id"]),
        ["technique_id", "tactic", "coverage_status", "intel_count", "incident_count", "hunt_count", "detection_count"],
    )
    st.dataframe(apply_status_colors(display_df, "coverage_status"), use_container_width=True)

st.divider()

# --- Top hunt candidates ---
st.subheader("Top Hunt Candidates")
candidates_df = candidates_from_coverage(coverage_df, hunts_df)
top_candidates_df = recommended_hunts(candidates_df, n=5)
if top_candidates_df.empty:
    st.success("No hunt candidates — all techniques have detection coverage.")
else:
    st.caption("Techniques without detection coverage, ranked by intel and incident signal.")
    display_df = top_candidates_df.copy()
    if "priority_score" in display_df.columns:
        display_df["priority_score"] = display_df["priority_score"].round(1)
    st.dataframe(
        safe_select(display_df, ["technique_id", "priority_score", "intel_count", "incident_count", "already_hunted"]),
        use_container_width=True,
    )

st.divider()

# --- Blind spot list ---
st.subheader("Blind Spots")
bs_df = blind_spots(coverage_df)
if bs_df.empty:
    st.success("No blind spots detected.")
else:
    st.dataframe(
        safe_select(bs_df, ["technique_id", "intel_count", "incident_count", "hunt_count", "detection_count"]),
        use_container_width=True,
    )

render_upstream_dependency()
render_related_views([("Hunt Operations", "5_Hunt_Operations")])
