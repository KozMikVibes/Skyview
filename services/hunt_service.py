from __future__ import annotations

from typing import Any

import pandas as pd

from app.utils.formatting import ensure_columns, safe_frame

HUNT_COLUMNS = [
    "hunt_id",
    "name",
    "hypothesis",
    "technique_id",
    "owner",
    "status",
    "created_at",
    "completed_at",
    "result",
    "findings_count",
    "detection_created",
]

RECOMMENDED_COLUMNS = [
    "technique_id",
    "intel_count",
    "incident_count",
    "avg_confidence",
    "already_hunted",
]


def normalize_hunts(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Normalize raw hunt records into the Hunt contract schema."""
    df = safe_frame(records)
    return ensure_columns(df, HUNT_COLUMNS)


def normalize_recommended_hunts(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Normalize candidate technique records for priority scoring."""
    df = safe_frame(records)
    return ensure_columns(df, RECOMMENDED_COLUMNS)


def hunt_status_summary(df: pd.DataFrame) -> dict[str, Any]:
    """Return KPI counts by status and detection conversion rate.

    detection_rate = hunts with detection_created==True / total completed hunts.
    Returns 0.0 when there are no completed hunts to avoid division by zero.
    """
    empty: dict[str, Any] = {
        "total": 0,
        "planned": 0,
        "in_progress": 0,
        "completed": 0,
        "detection_rate": 0.0,
    }
    if df.empty or "status" not in df.columns:
        return empty

    statuses = df["status"].astype(str).str.lower()
    completed_df = df[statuses == "completed"]
    completed_count = len(completed_df)

    if completed_count > 0:
        detections = int(
            pd.to_numeric(completed_df["detection_created"], errors="coerce")
            .fillna(0)
            .astype(bool)
            .sum()
        )
        detection_rate = round(detections / completed_count, 2)
    else:
        detection_rate = 0.0

    return {
        "total": len(df),
        "planned": int((statuses == "planned").sum()),
        "in_progress": int((statuses == "in_progress").sum()),
        "completed": completed_count,
        "detection_rate": detection_rate,
    }


def hunt_outcome_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Return a result × count DataFrame for completed hunts.

    Covers positive, negative, and None (incomplete/unknown) results.
    """
    if df.empty or "result" not in df.columns or "status" not in df.columns:
        return pd.DataFrame(columns=["result", "count"])

    completed = df[df["status"].astype(str).str.lower() == "completed"].copy()
    if completed.empty:
        return pd.DataFrame(columns=["result", "count"])

    counts = (
        completed["result"]
        .fillna("unknown")
        .astype(str)
        .value_counts()
        .rename_axis("result")
        .reset_index(name="count")
    )
    return counts.sort_values("count", ascending=False).reset_index(drop=True)


def score_hunt_priority(row: pd.Series) -> float:
    """Compute a numeric priority score for a candidate hunt technique.

    Formula:
      base        = intel_count * 2 + incident_count * 3
      confidence  = avg_confidence / 100   (0.0 – 1.0 bonus)
      penalty     = 5 if already_hunted else 0
      score       = max(0, base + confidence - penalty)

    Higher scores should be hunted first.
    """
    intel_count = int(row.get("intel_count") or 0)
    incident_count = int(row.get("incident_count") or 0)
    avg_confidence = float(row.get("avg_confidence") or 0)
    already_hunted = bool(row.get("already_hunted") or False)

    base = intel_count * 2 + incident_count * 3
    confidence_bonus = avg_confidence / 100.0
    penalty = 5.0 if already_hunted else 0.0

    return max(0.0, base + confidence_bonus - penalty)


def recommended_hunts(candidates_df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """Return the top-n candidate techniques ranked by priority score.

    Applies score_hunt_priority row-wise and sorts descending.
    The returned DataFrame includes a 'priority_score' column.
    """
    if candidates_df.empty:
        return pd.DataFrame(columns=RECOMMENDED_COLUMNS + ["priority_score"])

    scored = candidates_df.copy()
    scored["priority_score"] = scored.apply(score_hunt_priority, axis=1)
    return (
        scored.sort_values("priority_score", ascending=False)
        .head(n)
        .reset_index(drop=True)
    )


def merge_hunt_candidates(
    candidates_df: pd.DataFrame,
    hunts_df: pd.DataFrame,
) -> pd.DataFrame:
    """Enrich priority-scored candidates with current hunt status.

    Adds a 'hunt_status' column to candidates_df:
    - The most operationally relevant status for the technique is chosen using
      the priority order: in_progress > planned > completed > None.
    - Techniques with no matching hunt record get hunt_status = None.

    The input candidates_df must already have a 'priority_score' column
    (i.e. the output of recommended_hunts()). Input order is preserved.
    """
    if candidates_df.empty:
        return candidates_df.copy()

    _STATUS_PRIORITY: dict[str, int] = {"in_progress": 3, "planned": 2, "completed": 1}

    if hunts_df.empty or "technique_id" not in hunts_df.columns or "status" not in hunts_df.columns:
        result = candidates_df.copy()
        result["hunt_status"] = None
        return result

    # Assign numeric priority to each hunt row, then keep the highest per technique.
    hunt_status = (
        hunts_df[["technique_id", "status"]]
        .dropna(subset=["technique_id"])
        .copy()
    )
    hunt_status["_priority"] = (
        hunt_status["status"].astype(str).str.lower().map(_STATUS_PRIORITY).fillna(0).astype(int)
    )
    best = (
        hunt_status.sort_values("_priority", ascending=False)
        .drop_duplicates(subset=["technique_id"], keep="first")
        .set_index("technique_id")["status"]
        .str.lower()
    )

    result = candidates_df.copy()
    result["hunt_status"] = result["technique_id"].map(best)
    return result


def active_hunts(df: pd.DataFrame) -> pd.DataFrame:
    """Return in-progress hunts sorted oldest-first by created_at."""
    if df.empty or "status" not in df.columns:
        return pd.DataFrame(columns=HUNT_COLUMNS)
    active = df[df["status"].astype(str).str.lower() == "in_progress"].copy()
    if active.empty:
        return active
    return active.sort_values("created_at").reset_index(drop=True)


def completed_hunts(df: pd.DataFrame) -> pd.DataFrame:
    """Return completed hunts sorted newest-first by completed_at."""
    if df.empty or "status" not in df.columns:
        return pd.DataFrame(columns=HUNT_COLUMNS)
    done = df[df["status"].astype(str).str.lower() == "completed"].copy()
    if done.empty:
        return done
    return done.sort_values("completed_at", ascending=False).reset_index(drop=True)
