from __future__ import annotations

import logging

import pandas as pd
import streamlit as st

from app.utils.config import CACHE_TTL_SECONDS, USE_MOCK_DATA

logger = logging.getLogger(__name__)


@st.cache_data(ttl=CACHE_TTL_SECONDS)
def _load_jobs_for_banner() -> pd.DataFrame:
    """Load and enrich automation jobs for the freshness banner.

    Isolated from the page's own load_jobs() so the banner can be cached
    independently and reused across all pages without re-triggering page data.
    Returns an empty DataFrame on any failure — the banner degrades gracefully.
    """
    try:
        if USE_MOCK_DATA:
            from integrations.mock_data import get_mock_automation_jobs
            from services.automation_health_service import enrich_health, normalize_jobs
            return enrich_health(normalize_jobs(get_mock_automation_jobs()))
        else:
            # Live source not yet integrated — return empty so banner shows neutral state.
            return pd.DataFrame()
    except Exception as exc:
        logger.error("Freshness banner failed to load job data: %s", exc)
        return pd.DataFrame()


def _derive_system_status(jobs_df: pd.DataFrame) -> tuple[str, str]:
    """Return (level, message) based on job health categories.

    level is one of: "error", "warning", "success"
    """
    if jobs_df.empty or "health_category" not in jobs_df.columns:
        return "warning", "System status unknown — automation health data unavailable."

    cats = set(jobs_df["health_category"].dropna().unique())
    if "Failed" in cats:
        return "error", "🔴 Critical data pipelines failing — some dashboard data may be unreliable."
    if "Stale" in cats:
        return "warning", "🟡 Data partially stale — some sources have not synced recently."
    return "success", "🟢 All systems operational."


def render_freshness_banner() -> None:
    """Render the system-wide freshness and trust banner.

    Reads automation health data from cache. Safe to call on every page —
    will not trigger a new data load if the cache is warm.
    """
    jobs_df = _load_jobs_for_banner()
    level, message = _derive_system_status(jobs_df)

    if level == "error":
        st.error(message)
    elif level == "warning":
        st.warning(message)
    else:
        st.success(message)
