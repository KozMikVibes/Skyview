from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

import pandas as pd
import streamlit as st

from app.components.freshness_banner import render_freshness_banner
from app.components.simulation_panel import render_simulation_banner, render_simulation_panel
from app.components.global_filters import render_global_filters
from app.components.navigation_hints import render_related_views
from app.components.state_views import render_empty_state, render_error_state
from app.utils.config import CACHE_TTL_SECONDS, USE_MOCK_DATA
from app.utils.debug import render_debug_panel
from app.components.page_shell import render_page_shell
from app.utils.formatting import safe_select
from app.utils.source_mapper import all_known_sources
from app.utils.styling import apply_status_colors
from integrations.mock_data import get_mock_automation_jobs
from services.automation_health_service import (
    enrich_health,
    failed_jobs,
    health_summary,
    last_global_sync,
    normalize_jobs,
    source_summary,
    stale_jobs,
)

logger = logging.getLogger(__name__)

_JOB_TABLE_COLS = [
    "job_name", "source_system", "health_category", "freshness_status",
    "status", "last_run", "last_success", "duration_seconds", "records_processed",
]
_FAILED_TABLE_COLS = ["job_name", "source_system", "last_run", "last_success", "errors"]
_STALE_TABLE_COLS = ["job_name", "source_system", "last_run", "freshness_threshold_minutes", "records_processed"]


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def load_jobs() -> tuple[pd.DataFrame, list[str]]:
    """Load and enrich automation job records.

    Returns (enriched_df, error_messages).
    """
    errors: list[str] = []
    jobs_df: pd.DataFrame = pd.DataFrame()

    if USE_MOCK_DATA:
        try:
            jobs_df = normalize_jobs(get_mock_automation_jobs())
        except Exception as exc:
            logger.error("Failed to load mock automation jobs: %s", exc)
            errors.append("Failed to load mock automation data.")
    else:
        logger.warning("Live automation health source not configured; showing empty state.")
        errors.append("Automation health data source not yet integrated.")

    if jobs_df.empty:
        return jobs_df, errors

    try:
        jobs_df = enrich_health(jobs_df)
    except Exception as exc:
        logger.error("Failed to enrich automation job health: %s", exc)
        errors.append("Health classification failed; showing raw job data.")

    return jobs_df, errors


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

render_page_shell()

st.title("Automation Health")

if USE_MOCK_DATA:
    st.caption("⚠️ Displaying mock data — set USE_MOCK_DATA=false to use live sources.")

render_freshness_banner()
render_simulation_panel()
render_simulation_banner()

filters = render_global_filters(
    keys=["source_system"],
    source_options=all_known_sources(),
)

jobs_df, load_errors = load_jobs()

for msg in load_errors:
    render_error_state(msg)

if not USE_MOCK_DATA and jobs_df.empty:
    render_empty_state(
        "No automation health data is currently available. "
        "Configure a job telemetry source to populate this page."
    )
    st.stop()

# Apply source_system filter
selected_sources: list[str] = filters.get("source_system", [])  # type: ignore[assignment]
if selected_sources and not jobs_df.empty and "source_system" in jobs_df.columns:
    jobs_df = jobs_df[jobs_df["source_system"].isin(selected_sources)]

render_debug_panel("Automation Jobs", jobs_df)

# --- KPI row ---
summary = health_summary(jobs_df)
last_sync_dt = last_global_sync(jobs_df)
last_sync_str = last_sync_dt.strftime("%Y-%m-%d %H:%M UTC") if last_sync_dt else "—"

c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Jobs", summary["total"])
c2.metric("Healthy", summary["Healthy"])
c3.metric("Stale", summary["Stale"])
c4.metric("Failed", summary["Failed"])
c5.metric("Unknown", summary["Unknown"])
c6.metric("Last Global Sync", last_sync_str)

st.divider()

# --- Job health table ---
st.subheader("Job Health Overview")
if jobs_df.empty or "health_category" not in jobs_df.columns:
    render_empty_state("No job data available.")
else:
    display_df = safe_select(jobs_df, _JOB_TABLE_COLS).sort_values(
        ["health_category", "job_name"], na_position="last"
    )
    st.dataframe(
        apply_status_colors(display_df, "health_category"),
        use_container_width=True,
    )

st.divider()

# --- Failed jobs ---
st.subheader("Failed Jobs")
failed_df = failed_jobs(jobs_df)
if failed_df.empty:
    st.success("No failed jobs.")
else:
    st.dataframe(safe_select(failed_df, _FAILED_TABLE_COLS), use_container_width=True)

st.divider()

# --- Stale feeds ---
st.subheader("Stale Feeds")
stale_df = stale_jobs(jobs_df)
if stale_df.empty:
    st.success("No stale feeds detected.")
else:
    st.caption("Jobs whose last run exceeds their configured freshness threshold.")
    st.dataframe(safe_select(stale_df, _STALE_TABLE_COLS), use_container_width=True)

st.divider()

# --- Source system summary ---
st.subheader("Source System Summary")
src_df = source_summary(jobs_df)
if src_df.empty:
    render_empty_state("No source system data available.")
else:
    st.caption("One row per source system. last_run shows the most recent job run for that source.")
    st.dataframe(src_df, use_container_width=True)

render_related_views([
    ("MITRE Coverage", "4_MITRE_Coverage"),
    ("Hunt Operations", "5_Hunt_Operations"),
])
