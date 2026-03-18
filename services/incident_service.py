from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd

from app.utils.formatting import ensure_columns, safe_frame


INCIDENT_COLUMNS = [
    "id",
    "name",
    "severity",
    "status",
    "sourceBrand",
    "owner",
    "created",
    "closed",
    "mttd_minutes",
    "mttr_minutes",
    "mitre_techniques",
    "alert_source",
]

_SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def normalize_incidents(records: list[dict[str, Any]]) -> pd.DataFrame:
    df = safe_frame(records)
    return ensure_columns(df, INCIDENT_COLUMNS)


def format_incident_dates(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy with 'created' and 'closed' formatted as 'YYYY-MM-DD HH:MM'."""
    out = df.copy()
    for col in ("created", "closed"):
        if col in out.columns:
            out[col] = pd.to_datetime(out[col], errors="coerce").dt.strftime("%Y-%m-%d %H:%M")
    return out


def sort_incidents(df: pd.DataFrame) -> pd.DataFrame:
    """Sort by severity (critical first) then created (newest first)."""
    if df.empty:
        return df
    sev_cat = pd.CategoricalDtype(categories=_SEVERITY_ORDER, ordered=True)
    out = df.copy()
    out["_sev"] = out["severity"].astype(str).str.lower().astype(sev_cat)
    out["_created"] = pd.to_datetime(out["created"], errors="coerce")
    out = out.sort_values(["_sev", "_created"], ascending=[True, False])
    return out.drop(columns=["_sev", "_created"]).reset_index(drop=True)


def open_incidents(df: pd.DataFrame) -> pd.DataFrame:
    """Return only open (non-closed) incidents."""
    if df.empty or "status" not in df.columns:
        return pd.DataFrame(columns=INCIDENT_COLUMNS)
    return df[df["status"].astype(str).str.lower() != "closed"].reset_index(drop=True)


def closed_incidents(df: pd.DataFrame) -> pd.DataFrame:
    """Return only closed incidents."""
    if df.empty or "status" not in df.columns:
        return pd.DataFrame(columns=INCIDENT_COLUMNS)
    return df[df["status"].astype(str).str.lower() == "closed"].reset_index(drop=True)


def open_incidents_count(df: pd.DataFrame) -> int:
    if df.empty:
        return 0
    return int(df["status"].astype(str).str.lower().ne("closed").sum())


def high_critical_count(df: pd.DataFrame) -> int:
    if df.empty:
        return 0
    severities = df["severity"].astype(str).str.lower()
    return int(severities.isin(["high", "critical"]).sum())


def avg_mttr(df: pd.DataFrame) -> float:
    """Average MTTR over closed incidents only (open incidents have no resolution time)."""
    if df.empty or "mttr_minutes" not in df.columns:
        return 0.0
    series = pd.to_numeric(df["mttr_minutes"], errors="coerce").dropna()
    return round(float(series.mean()), 2) if not series.empty else 0.0


def avg_mttd(df: pd.DataFrame) -> float:
    if df.empty or "mttd_minutes" not in df.columns:
        return 0.0
    series = pd.to_numeric(df["mttd_minutes"], errors="coerce").dropna()
    return round(float(series.mean()), 2) if not series.empty else 0.0


def top_alert_sources(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["alert_source", "count"])
    counts = Counter(df["alert_source"].dropna().astype(str))
    return pd.DataFrame(
        [{"alert_source": source, "count": count} for source, count in counts.items()]
    ).sort_values("count", ascending=False).head(n)


def incident_severity_trends(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["severity", "count"])
    counts = Counter(df["severity"].dropna().astype(str))
    return pd.DataFrame(
        [{"severity": severity, "count": count} for severity, count in counts.items()]
    ).sort_values("count", ascending=False)


def incident_status_trends(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["status", "count"])
    counts = Counter(df["status"].dropna().astype(str))
    return pd.DataFrame(
        [{"status": status, "count": count} for status, count in counts.items()]
    ).sort_values("count", ascending=False)
