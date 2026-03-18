from __future__ import annotations

import pandas as pd

from services.hunt_service import (
    active_hunts,
    completed_hunts,
    hunt_outcome_summary,
    hunt_status_summary,
    merge_hunt_candidates,
    normalize_hunts,
    normalize_recommended_hunts,
    recommended_hunts,
    score_hunt_priority,
)


# --- normalize_hunts ---

def test_normalize_hunts_empty():
    df = normalize_hunts([])
    assert df.empty


def test_normalize_hunts_fills_missing_columns():
    df = normalize_hunts([{"hunt_id": "h1", "technique_id": "T1059.001"}])
    assert "owner" in df.columns
    assert "detection_created" in df.columns
    assert "completed_at" in df.columns


# --- normalize_recommended_hunts ---

def test_normalize_recommended_hunts_empty():
    df = normalize_recommended_hunts([])
    assert df.empty


def test_normalize_recommended_hunts_fills_missing_columns():
    df = normalize_recommended_hunts([{"technique_id": "T1059.001"}])
    assert "intel_count" in df.columns
    assert "incident_count" in df.columns
    assert "avg_confidence" in df.columns
    assert "already_hunted" in df.columns


def test_normalize_recommended_hunts_partial_record():
    df = normalize_recommended_hunts([{"technique_id": "T1059.001", "intel_count": 3}])
    assert df.iloc[0]["intel_count"] == 3
    assert "avg_confidence" in df.columns


# --- hunt_status_summary ---

def _make_hunts(*statuses: str, detection_created: list[bool] | None = None) -> pd.DataFrame:
    rows = []
    for i, s in enumerate(statuses):
        dc = detection_created[i] if detection_created else False
        rows.append({
            "hunt_id": f"h{i}",
            "status": s,
            "detection_created": dc,
            "result": "positive" if dc else None,
        })
    return pd.DataFrame(rows)


def test_hunt_status_summary_empty():
    result = hunt_status_summary(pd.DataFrame())
    assert result["total"] == 0
    assert result["planned"] == 0
    assert result["in_progress"] == 0
    assert result["completed"] == 0
    assert result["detection_rate"] == 0.0


def test_hunt_status_summary_counts():
    df = _make_hunts("planned", "in_progress", "completed", "completed")
    result = hunt_status_summary(df)
    assert result["total"] == 4
    assert result["planned"] == 1
    assert result["in_progress"] == 1
    assert result["completed"] == 2


def test_hunt_status_summary_detection_rate():
    df = _make_hunts(
        "completed", "completed", "completed",
        detection_created=[True, True, False],
    )
    result = hunt_status_summary(df)
    assert result["detection_rate"] == round(2 / 3, 2)


def test_hunt_status_summary_no_completed_no_division_error():
    df = _make_hunts("planned", "in_progress")
    result = hunt_status_summary(df)
    assert result["detection_rate"] == 0.0


def test_hunt_status_summary_all_detections():
    df = _make_hunts("completed", "completed", detection_created=[True, True])
    result = hunt_status_summary(df)
    assert result["detection_rate"] == 1.0


# --- hunt_outcome_summary ---

def test_hunt_outcome_summary_empty():
    result = hunt_outcome_summary(pd.DataFrame())
    assert result.empty


def test_hunt_outcome_summary_missing_status_column():
    df = pd.DataFrame({"result": ["positive", "negative"]})
    result = hunt_outcome_summary(df)
    assert result.empty


def test_hunt_outcome_summary_counts():
    df = pd.DataFrame({
        "status": ["completed", "completed", "completed", "in_progress"],
        "result": ["positive", "negative", "positive", None],
    })
    result = hunt_outcome_summary(df)
    counts = dict(zip(result["result"], result["count"]))
    assert counts["positive"] == 2
    assert counts["negative"] == 1
    assert "in_progress" not in result["result"].values


def test_hunt_outcome_summary_none_result_labelled_unknown():
    df = pd.DataFrame({
        "status": ["completed"],
        "result": [None],
    })
    result = hunt_outcome_summary(df)
    assert "unknown" in result["result"].values


# --- score_hunt_priority ---

def _candidate(**kwargs) -> pd.Series:
    defaults = {
        "intel_count": 0,
        "incident_count": 0,
        "avg_confidence": 0,
        "already_hunted": False,
    }
    defaults.update(kwargs)
    return pd.Series(defaults)


def test_score_higher_intel_incident_gives_higher_score():
    low = score_hunt_priority(_candidate(intel_count=1, incident_count=0))
    high = score_hunt_priority(_candidate(intel_count=2, incident_count=2))
    assert high > low


def test_score_high_confidence_increases_score():
    base = score_hunt_priority(_candidate(intel_count=1, avg_confidence=0))
    boosted = score_hunt_priority(_candidate(intel_count=1, avg_confidence=100))
    assert boosted > base


def test_score_already_hunted_reduces_score():
    fresh = score_hunt_priority(_candidate(intel_count=2, incident_count=1))
    hunted = score_hunt_priority(_candidate(intel_count=2, incident_count=1, already_hunted=True))
    assert fresh > hunted


def test_score_never_negative():
    score = score_hunt_priority(_candidate(already_hunted=True))
    assert score >= 0.0


def test_score_zero_signal_zero_score():
    score = score_hunt_priority(_candidate())
    assert score == 0.0


# --- recommended_hunts ---

def _make_candidates() -> pd.DataFrame:
    return pd.DataFrame([
        {"technique_id": "T1", "intel_count": 3, "incident_count": 2, "avg_confidence": 90, "already_hunted": False},
        {"technique_id": "T2", "intel_count": 1, "incident_count": 0, "avg_confidence": 50, "already_hunted": False},
        {"technique_id": "T3", "intel_count": 0, "incident_count": 0, "avg_confidence": 0,  "already_hunted": False},
    ])


def test_recommended_hunts_empty():
    result = recommended_hunts(pd.DataFrame())
    assert result.empty


def test_recommended_hunts_returns_at_most_n():
    result = recommended_hunts(_make_candidates(), n=2)
    assert len(result) == 2


def test_recommended_hunts_sorted_descending():
    result = recommended_hunts(_make_candidates(), n=10)
    scores = result["priority_score"].tolist()
    assert scores == sorted(scores, reverse=True)


def test_recommended_hunts_already_hunted_scores_lower():
    df = pd.DataFrame([
        {"technique_id": "T1", "intel_count": 2, "incident_count": 1, "avg_confidence": 80, "already_hunted": False},
        {"technique_id": "T2", "intel_count": 2, "incident_count": 1, "avg_confidence": 80, "already_hunted": True},
    ])
    result = recommended_hunts(df, n=10)
    t1_score = result[result["technique_id"] == "T1"]["priority_score"].iloc[0]
    t2_score = result[result["technique_id"] == "T2"]["priority_score"].iloc[0]
    assert t1_score > t2_score


# --- active_hunts ---

def test_active_hunts_returns_only_in_progress():
    df = pd.DataFrame({
        "hunt_id": ["h1", "h2", "h3"],
        "status": ["in_progress", "completed", "planned"],
        "created_at": ["2024-01-01", "2024-01-02", "2024-01-03"],
    })
    result = active_hunts(df)
    assert list(result["status"]) == ["in_progress"]


def test_active_hunts_sorted_oldest_first():
    df = pd.DataFrame({
        "hunt_id": ["h1", "h2"],
        "status": ["in_progress", "in_progress"],
        "created_at": ["2024-01-05", "2024-01-01"],
    })
    result = active_hunts(df)
    assert result.iloc[0]["hunt_id"] == "h2"


def test_active_hunts_empty_df():
    result = active_hunts(pd.DataFrame())
    assert result.empty


# --- completed_hunts ---

def test_completed_hunts_returns_only_completed():
    df = pd.DataFrame({
        "hunt_id": ["h1", "h2"],
        "status": ["completed", "in_progress"],
        "completed_at": ["2024-01-10", None],
    })
    result = completed_hunts(df)
    assert list(result["status"]) == ["completed"]


def test_completed_hunts_sorted_newest_first():
    df = pd.DataFrame({
        "hunt_id": ["h1", "h2"],
        "status": ["completed", "completed"],
        "completed_at": ["2024-01-01", "2024-01-10"],
    })
    result = completed_hunts(df)
    assert result.iloc[0]["hunt_id"] == "h2"


def test_completed_hunts_empty_df():
    result = completed_hunts(pd.DataFrame())
    assert result.empty


# --- merge_hunt_candidates ---

def _make_scored_candidates(*technique_ids: str) -> pd.DataFrame:
    rows = [
        {
            "technique_id": tid,
            "intel_count": 1,
            "incident_count": 0,
            "avg_confidence": 0.0,
            "already_hunted": False,
            "priority_score": float(i + 1),
        }
        for i, tid in enumerate(technique_ids)
    ]
    return pd.DataFrame(rows)


def test_merge_hunt_candidates_empty_candidates():
    result = merge_hunt_candidates(pd.DataFrame(), pd.DataFrame())
    assert result.empty


def test_merge_hunt_candidates_no_hunts_gives_none_status():
    candidates = _make_scored_candidates("T1566.001", "T1059.001")
    result = merge_hunt_candidates(candidates, pd.DataFrame())
    assert result["hunt_status"].isna().all()


def test_merge_hunt_candidates_matching_hunt_sets_status():
    candidates = _make_scored_candidates("T1566.001")
    hunts = pd.DataFrame({"technique_id": ["T1566.001"], "status": ["in_progress"]})
    result = merge_hunt_candidates(candidates, hunts)
    assert result.iloc[0]["hunt_status"] == "in_progress"


def test_merge_hunt_candidates_unmatched_technique_gets_none():
    candidates = _make_scored_candidates("T1566.001", "T1003.001")
    hunts = pd.DataFrame({"technique_id": ["T1566.001"], "status": ["planned"]})
    result = merge_hunt_candidates(candidates, hunts)
    t1003_row = result[result["technique_id"] == "T1003.001"].iloc[0]
    assert pd.isna(t1003_row["hunt_status"])


def test_merge_hunt_candidates_in_progress_beats_planned():
    candidates = _make_scored_candidates("T1566.001")
    hunts = pd.DataFrame({
        "technique_id": ["T1566.001", "T1566.001"],
        "status": ["planned", "in_progress"],
    })
    result = merge_hunt_candidates(candidates, hunts)
    assert result.iloc[0]["hunt_status"] == "in_progress"


def test_merge_hunt_candidates_planned_beats_completed():
    candidates = _make_scored_candidates("T1566.001")
    hunts = pd.DataFrame({
        "technique_id": ["T1566.001", "T1566.001"],
        "status": ["completed", "planned"],
    })
    result = merge_hunt_candidates(candidates, hunts)
    assert result.iloc[0]["hunt_status"] == "planned"


def test_merge_hunt_candidates_preserves_priority_score():
    candidates = _make_scored_candidates("T1566.001", "T1059.001")
    result = merge_hunt_candidates(candidates, pd.DataFrame())
    assert "priority_score" in result.columns
    assert list(result["priority_score"]) == [1.0, 2.0]


def test_merge_hunt_candidates_hunts_df_missing_status_column():
    """hunts_df with technique_id but no status column must not raise."""
    candidates = _make_scored_candidates("T1566.001")
    hunts = pd.DataFrame({"technique_id": ["T1566.001"]})
    result = merge_hunt_candidates(candidates, hunts)
    assert pd.isna(result.iloc[0]["hunt_status"])
