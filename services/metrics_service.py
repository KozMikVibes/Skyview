from __future__ import annotations

import pandas as pd

from services.incident_service import avg_mttd, avg_mttr, high_critical_count, open_incidents_count
from services.intel_service import top_actors, top_techniques_from_indicators


def executive_metrics(incidents_df: pd.DataFrame, indicators_df: pd.DataFrame) -> dict:
    return {
        "open_incidents": open_incidents_count(incidents_df),
        "high_critical": high_critical_count(incidents_df),
        "new_indicators": int(len(indicators_df.index)),
        "avg_mttr_minutes": avg_mttr(incidents_df),
        "avg_mttd_minutes": avg_mttd(incidents_df),
    }


def executive_rankings(incidents_df: pd.DataFrame, indicators_df: pd.DataFrame) -> dict:
    return {
        "top_techniques": top_techniques_from_indicators(indicators_df, n=10),
        "top_actors": top_actors(indicators_df, n=10),
    }
