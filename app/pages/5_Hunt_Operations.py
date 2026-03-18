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
from services.hunt_service import (
    active_hunts,
    completed_hunts,
    hunt_outcome_summary,
    hunt_status_summary,
    merge_hunt_candidates,
    normalize_hunts,
    recommended_hunts,
)
from services.incident_service import normalize_incidents
from services.intel_service import normalize_indicators
from services.mitre_service import (
    build_coverage_table,
    candidates_from_coverage,
)

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_hunts(tenant_id: str) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """Load hunt queue and derive recommendation candidates from MITRE coverage.

    Returns (hunts_df, candidates_df, error_messages).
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
            logger.error("Failed to load mock hunt data: %s", exc)
            errors.append("Failed to load mock data.")
    else:
        logger.warning("Live hunt data source not configured; showing empty state.")
        errors.append("Hunt tracking data source not yet integrated.")

        try:
            indicators_df = normalize_indicators(
                OpenCTIClient(tenant_id=tenant_id).get_indicators(first=500)
            )
        except Exception as exc:
            logger.error("Failed to load indicators for hunt candidates: %s", exc)
            errors.append("Threat intelligence data unavailable — hunt candidates may be incomplete.")

        try:
            incidents_df = normalize_incidents(
                XSOARClient(tenant_id=tenant_id).get_incidents(tenant_id=tenant_id, size=500)
            )
        except Exception as exc:
            logger.error("Failed to load incidents for hunt candidates: %s", exc)
            errors.append("Incident data unavailable — hunt candidates may be incomplete.")

    coverage_df = build_coverage_table(indicators_df, incidents_df, hunts_df, detections)
    candidates_df = candidates_from_coverage(coverage_df, hunts_df)
    return hunts_df, candidates_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

st.title("Hunt Operations")

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

render_global_filters(keys=["time_range"])

tenant_id = st.session_state.get("tenant_id", "")
hunts_df, candidates_df, load_errors = load_hunts(tenant_id)

for msg in load_errors:
    render_error_state(msg)

if not USE_MOCK_DATA and hunts_df.empty and candidates_df.empty:
    render_empty_state(
        "No hunt data is currently available. "
        "Configure a hunt tracking data source to populate this page."
    )
    st.stop()

render_debug_panel("Hunts", hunts_df)
render_debug_panel("Candidates", candidates_df)

# --- KPI row ---
summary = hunt_status_summary(hunts_df)
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Hunts", summary["total"])
c2.metric("Planned", summary["planned"])
c3.metric("Active", summary["in_progress"])
c4.metric("Completed", summary["completed"])
c5.metric("Detection Rate", f"{summary['detection_rate']:.0%}")

st.divider()

# --- Status and outcome charts ---
left, right = st.columns(2)

with left:
    st.subheader("Hunt Status Breakdown")
    if hunts_df.empty:
        render_empty_state("No hunt data available.")
    else:
        status_df = (
            hunts_df["status"]
            .astype(str)
            .str.lower()
            .value_counts()
            .rename_axis("status")
            .reset_index(name="count")
        )
        render_chart(status_df, "status", "count", "Hunts by Status")

with right:
    st.subheader("Hunt Outcome Summary")
    outcome_df = hunt_outcome_summary(hunts_df)
    render_chart(outcome_df, "result", "count", "Completed Hunt Outcomes")

st.divider()

# --- Recommended hunts ---
st.subheader("Recommended Hunts")
recs_df = recommended_hunts(candidates_df, n=10)
merged_recs_df = merge_hunt_candidates(recs_df, hunts_df)
if merged_recs_df.empty:
    render_empty_state("No hunt recommendations available.")
else:
    st.caption("Techniques without detection coverage, ranked by intel and incident signal.")
    display_df = merged_recs_df.copy()
    if "priority_score" in display_df.columns:
        display_df["priority_score"] = display_df["priority_score"].round(1)
    display_df = safe_select(
        display_df,
        ["technique_id", "priority_score", "intel_count", "incident_count", "already_hunted", "hunt_status"],
    )
    st.dataframe(
        apply_status_colors(display_df, "hunt_status")
        if "hunt_status" in display_df.columns
        else display_df,
        use_container_width=True,
    )

st.divider()

# --- Active hunt queue ---
st.subheader("Active Hunt Queue")
active_df = active_hunts(hunts_df)
if active_df.empty:
    render_empty_state("No active hunts in progress.")
else:
    st.dataframe(
        safe_select(active_df, ["hunt_id", "name", "technique_id", "owner", "created_at"]),
        use_container_width=True,
    )

st.divider()

# --- Completed hunts ---
st.subheader("Completed Hunts")
done_df = completed_hunts(hunts_df)
if done_df.empty:
    render_empty_state("No completed hunts.")
else:
    st.dataframe(
        safe_select(done_df, ["hunt_id", "name", "technique_id", "owner", "result", "findings_count", "detection_created", "completed_at"]),
        use_container_width=True,
    )

render_upstream_dependency()
render_related_views([("MITRE Coverage", "4_MITRE_Coverage")])
