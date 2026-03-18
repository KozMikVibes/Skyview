from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd

from app.utils.formatting import ensure_columns, safe_frame

# Raw input fields per the Automation Health data contract.
# Derived fields (freshness_status, health_status, health_category) are added
# by enrich_health and are NOT part of the normalization contract.
HEALTH_COLUMNS = [
    "job_name",
    "source_system",
    "status",
    "last_run",
    "last_success",
    "duration_seconds",
    "records_processed",
    "errors",
    "freshness_threshold_minutes",
]

# Default staleness threshold used when freshness_threshold_minutes is absent.
STALE_THRESHOLD_HOURS: int = 24

HEALTH_CATEGORIES = ["Healthy", "Stale", "Failed", "Unknown"]


def normalize_jobs(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Normalize raw automation job records into the Automation Health contract schema."""
    df = safe_frame(records)
    return ensure_columns(df, HEALTH_COLUMNS)


def _parse_dt(value: Any) -> datetime | None:
    """Parse a datetime-like value to a UTC-aware datetime, or return None."""
    try:
        null = pd.isna(value)
    except (TypeError, ValueError):
        null = value is None
    if null:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value)
        except (ValueError, TypeError):
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def classify_freshness(row: pd.Series) -> str:
    """Derive a freshness status for a single job row.

    Uses freshness_threshold_minutes when present; falls back to
    STALE_THRESHOLD_HOURS * 60 otherwise.

    Returns one of: "Fresh", "Stale".
    """
    last_run = row.get("last_run")
    threshold_raw = row.get("freshness_threshold_minutes")

    try:
        threshold_null = pd.isna(threshold_raw)
    except (TypeError, ValueError):
        threshold_null = threshold_raw is None
    if threshold_null:
        threshold_minutes = STALE_THRESHOLD_HOURS * 60.0
    else:
        try:
            threshold_minutes = float(threshold_raw)
        except (TypeError, ValueError):
            threshold_minutes = STALE_THRESHOLD_HOURS * 60.0

    last_run_dt = _parse_dt(last_run)
    if last_run_dt is None:
        return "Stale"

    age_minutes = (datetime.now(tz=timezone.utc) - last_run_dt).total_seconds() / 60.0
    return "Fresh" if age_minutes <= threshold_minutes else "Stale"


def classify_health(row: pd.Series) -> str:
    """Derive a health category for a single job row.

    Expects freshness_status to already be set on the row (by enrich_health).

    Priority order:
      1. Failed  — status == "failed" OR errors field is non-empty/non-null
      2. Stale   — freshness_status == "Stale"
      3. Healthy — status == "success" AND freshness_status == "Fresh" AND no errors
      4. Unknown — anything else (missing status, unrecognised value)
    """
    status = str(row.get("status") or "").strip().lower()
    errors = row.get("errors")
    freshness = str(row.get("freshness_status") or "").strip()

    # --- Failed ---
    errors_is_null = pd.isna(errors) if not isinstance(errors, (list, dict)) else False
    has_errors = (
        not errors_is_null
        and bool(errors)
        and str(errors).strip().lower() not in ("", "[]", "{}", "none", "null", "nan")
    )
    if status == "failed" or has_errors:
        return "Failed"

    # --- Stale ---
    if freshness == "Stale":
        return "Stale"

    # --- Healthy ---
    if status == "success" and freshness == "Fresh":
        return "Healthy"

    # --- Unknown ---
    return "Unknown"


def enrich_health(df: pd.DataFrame) -> pd.DataFrame:
    """Add freshness_status, health_category, and health_status columns.

    Always overwrites any pre-existing values in those columns.
    Returns a new DataFrame; does not mutate the input.
    """
    if df.empty:
        result = df.copy()
        result["freshness_status"] = pd.Series(dtype=str)
        result["health_category"] = pd.Series(dtype=str)
        result["health_status"] = pd.Series(dtype=str)
        return result

    result = df.copy()
    result["freshness_status"] = result.apply(classify_freshness, axis=1)
    result["health_category"] = result.apply(classify_health, axis=1)
    result["health_status"] = result["health_category"]
    return result


def health_summary(df: pd.DataFrame) -> dict[str, int]:
    """Return counts per health_category for KPI display.

    Always returns all four categories plus 'total', safe on empty input.
    """
    empty: dict[str, int] = {c: 0 for c in HEALTH_CATEGORIES}
    empty["total"] = 0

    if df.empty or "health_category" not in df.columns:
        return empty

    counts = df["health_category"].value_counts().to_dict()
    return {
        "Healthy": counts.get("Healthy", 0),
        "Stale": counts.get("Stale", 0),
        "Failed": counts.get("Failed", 0),
        "Unknown": counts.get("Unknown", 0),
        "total": len(df),
    }


def failed_jobs(df: pd.DataFrame) -> pd.DataFrame:
    """Return Failed jobs sorted oldest last_run first (longest-failing first)."""
    if df.empty or "health_category" not in df.columns:
        return pd.DataFrame(columns=HEALTH_COLUMNS + ["health_category"])
    failed = df[df["health_category"] == "Failed"].copy()
    if failed.empty:
        return failed
    return failed.sort_values("last_run", ascending=True, na_position="first").reset_index(drop=True)


def stale_jobs(df: pd.DataFrame) -> pd.DataFrame:
    """Return Stale jobs sorted oldest last_run first (stalest first)."""
    if df.empty or "health_category" not in df.columns:
        return pd.DataFrame(columns=HEALTH_COLUMNS + ["health_category"])
    stale = df[df["health_category"] == "Stale"].copy()
    if stale.empty:
        return stale
    return stale.sort_values("last_run", ascending=True, na_position="first").reset_index(drop=True)


def source_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Return one row per source_system with job counts per health category and most recent last_run.

    Columns: source_system, total, Healthy, Stale, Failed, Unknown, last_run
    Sorted by last_run ascending (stalest source first; null last_run first).
    """
    empty_cols = ["source_system", "total", "Healthy", "Stale", "Failed", "Unknown", "last_run"]
    if df.empty or "source_system" not in df.columns or "health_category" not in df.columns:
        return pd.DataFrame(columns=empty_cols)

    counts = (
        df.groupby(["source_system", "health_category"])
        .size()
        .unstack(fill_value=0)
        .reset_index()
    )
    for cat in HEALTH_CATEGORIES:
        if cat not in counts.columns:
            counts[cat] = 0
    counts["total"] = counts[list(HEALTH_CATEGORIES)].sum(axis=1)

    most_recent = df.groupby("source_system")["last_run"].max().reset_index()
    summary = counts.merge(most_recent, on="source_system", how="left")
    return (
        summary[empty_cols]
        .sort_values("last_run", ascending=True, na_position="first")
        .reset_index(drop=True)
    )


def last_global_sync(df: pd.DataFrame) -> datetime | None:
    """Return the most recent last_run timestamp across all jobs as a UTC-aware datetime.

    Returns None if the DataFrame is empty or all last_run values are null.
    """
    if df.empty or "last_run" not in df.columns:
        return None

    best: datetime | None = None
    for val in df["last_run"]:
        dt = _parse_dt(val)
        if dt is not None and (best is None or dt > best):
            best = dt
    return best
