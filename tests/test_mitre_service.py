from __future__ import annotations

import pandas as pd

from services.mitre_service import (
    blind_spots,
    build_coverage_table,
    candidates_from_coverage,
    coverage_heatmap_data,
    coverage_summary,
    derive_coverage_status,
    top_uncovered_techniques,
)
from services.hunt_service import normalize_hunts, RECOMMENDED_COLUMNS


# --- derive_coverage_status ---

def _row(**kwargs) -> pd.Series:
    defaults = {"intel_count": 0, "incident_count": 0, "hunt_count": 0, "detection_count": 0}
    defaults.update(kwargs)
    return pd.Series(defaults)


def test_detected_when_detection_count_positive():
    assert derive_coverage_status(_row(detection_count=1)) == "Detected"


def test_detected_takes_priority_over_hunt():
    assert derive_coverage_status(_row(detection_count=2, hunt_count=3)) == "Detected"


def test_hunted_only_when_hunt_but_no_detection():
    assert derive_coverage_status(_row(hunt_count=1)) == "Hunted Only"


def test_intel_only_when_intel_but_no_hunt_or_detection():
    assert derive_coverage_status(_row(intel_count=5)) == "Intel Only"


def test_blind_spot_when_all_zero():
    assert derive_coverage_status(_row()) == "Blind Spot"


def test_blind_spot_explicit_zeros():
    assert derive_coverage_status(_row(intel_count=0, incident_count=0, hunt_count=0, detection_count=0)) == "Blind Spot"


def test_blind_spot_incident_count_only():
    # incident_count alone does not grant a coverage status per the data contract
    assert derive_coverage_status(_row(incident_count=3)) == "Blind Spot"


# --- build_coverage_table ---

def _make_indicators(techniques: list[list[str]]) -> pd.DataFrame:
    return pd.DataFrame({"mitre_techniques": techniques})


def _make_incidents(techniques: list[list[str]]) -> pd.DataFrame:
    return pd.DataFrame({"mitre_techniques": techniques})


def _make_hunts(technique_ids: list[str]) -> pd.DataFrame:
    return pd.DataFrame({"technique_id": technique_ids})


def test_build_coverage_table_empty_inputs():
    df = build_coverage_table(pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), [])
    assert df.empty


def test_build_coverage_table_intel_only():
    indicators = _make_indicators([["T1059.001"]])
    df = build_coverage_table(indicators, pd.DataFrame(), pd.DataFrame(), [])
    row = df[df["technique_id"] == "T1059.001"].iloc[0]
    assert row["intel_count"] == 1
    assert row["coverage_status"] == "Intel Only"


def test_build_coverage_table_detected():
    indicators = _make_indicators([["T1059.001"]])
    detections = [{"technique_id": "T1059.001"}]
    df = build_coverage_table(indicators, pd.DataFrame(), pd.DataFrame(), detections)
    row = df[df["technique_id"] == "T1059.001"].iloc[0]
    assert row["detection_count"] == 1
    assert row["coverage_status"] == "Detected"


def test_build_coverage_table_hunted_only():
    hunts = _make_hunts(["T1105"])
    df = build_coverage_table(pd.DataFrame(), pd.DataFrame(), hunts, [])
    row = df[df["technique_id"] == "T1105"].iloc[0]
    assert row["hunt_count"] == 1
    assert row["coverage_status"] == "Hunted Only"


def test_build_coverage_table_string_technique_value():
    # Service must handle bare string technique values, not just lists
    indicators = pd.DataFrame({"mitre_techniques": ["T1078"]})
    df = build_coverage_table(indicators, pd.DataFrame(), pd.DataFrame(), [])
    row = df[df["technique_id"] == "T1078"].iloc[0]
    assert row["intel_count"] == 1
    assert row["coverage_status"] == "Intel Only"


def test_build_coverage_table_multiple_sources():
    indicators = _make_indicators([["T1566.001"], ["T1566.001", "T1071.001"]])
    incidents = _make_incidents([["T1566.001"]])
    hunts = _make_hunts(["T1071.001"])
    detections = [{"technique_id": "T1566.001"}]
    df = build_coverage_table(indicators, incidents, hunts, detections)

    t1566 = df[df["technique_id"] == "T1566.001"].iloc[0]
    assert t1566["intel_count"] == 2
    assert t1566["incident_count"] == 1
    assert t1566["detection_count"] == 1
    assert t1566["coverage_status"] == "Detected"

    t1071 = df[df["technique_id"] == "T1071.001"].iloc[0]
    assert t1071["intel_count"] == 1
    assert t1071["hunt_count"] == 1
    assert t1071["coverage_status"] == "Hunted Only"


# --- coverage_summary ---

def test_coverage_summary_empty():
    result = coverage_summary(pd.DataFrame())
    assert result["total"] == 0
    assert result["Blind Spot"] == 0


def test_coverage_summary_counts():
    df = pd.DataFrame(
        {"coverage_status": ["Detected", "Detected", "Blind Spot", "Intel Only"]}
    )
    result = coverage_summary(df)
    assert result["Detected"] == 2
    assert result["Blind Spot"] == 1
    assert result["Intel Only"] == 1
    assert result["Hunted Only"] == 0
    assert result["total"] == 4


# --- blind_spots ---

def test_blind_spots_returns_only_blind_spots():
    df = pd.DataFrame(
        {
            "technique_id": ["T1", "T2", "T3"],
            "coverage_status": ["Detected", "Blind Spot", "Intel Only"],
            "intel_count": [1, 0, 2],
            "incident_count": [0, 0, 0],
            "hunt_count": [0, 0, 0],
            "detection_count": [1, 0, 0],
            "technique_name": [None, None, None],
            "tactic": [None, None, None],
        }
    )
    result = blind_spots(df)
    assert list(result["technique_id"]) == ["T2"]


def test_blind_spots_sorted_by_technique_id():
    df = pd.DataFrame(
        {
            "technique_id": ["T1200", "T1078", "T1003"],
            "coverage_status": ["Blind Spot", "Blind Spot", "Blind Spot"],
            "intel_count": [0, 0, 0],
            "incident_count": [0, 0, 0],
            "hunt_count": [0, 0, 0],
            "detection_count": [0, 0, 0],
            "technique_name": [None, None, None],
            "tactic": [None, None, None],
        }
    )
    result = blind_spots(df)
    assert list(result["technique_id"]) == ["T1003", "T1078", "T1200"]


def test_blind_spots_empty_df():
    assert blind_spots(pd.DataFrame()).empty


# --- top_uncovered_techniques ---

def test_top_uncovered_excludes_detected():
    df = pd.DataFrame(
        {
            "technique_id": ["T1", "T2", "T3"],
            "coverage_status": ["Detected", "Blind Spot", "Intel Only"],
            "intel_count": [1, 0, 5],
            "incident_count": [0, 0, 2],
            "hunt_count": [0, 0, 0],
            "detection_count": [1, 0, 0],
            "technique_name": [None, None, None],
            "tactic": [None, None, None],
        }
    )
    result = top_uncovered_techniques(df, n=5)
    assert "T1" not in result["technique_id"].values
    assert result.iloc[0]["technique_id"] == "T3"  # highest signal (5+2=7)


# --- normalize_hunts ---

def test_normalize_hunts_empty():
    df = normalize_hunts([])
    assert df.empty


def test_normalize_hunts_fills_missing_columns():
    df = normalize_hunts([{"hunt_id": "h1", "technique_id": "T1059.001"}])
    assert "owner" in df.columns
    assert "detection_created" in df.columns


# --- build_coverage_table tactic enrichment ---

def test_build_coverage_table_populates_known_tactic():
    indicators = _make_indicators([["T1566.001"]])
    df = build_coverage_table(indicators, pd.DataFrame(), pd.DataFrame(), [])
    row = df[df["technique_id"] == "T1566.001"].iloc[0]
    assert row["tactic"] == "Initial Access"


def test_build_coverage_table_unknown_technique_gets_unknown_tactic():
    indicators = _make_indicators([["T9999.999"]])
    df = build_coverage_table(indicators, pd.DataFrame(), pd.DataFrame(), [])
    row = df[df["technique_id"] == "T9999.999"].iloc[0]
    assert row["tactic"] == "Unknown"


# --- coverage_heatmap_data ---

def _make_coverage_df() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "technique_id": ["T1566.001", "T1059.001", "T1105"],
            "tactic": ["Initial Access", "Execution", "Command and Control"],
            "coverage_status": ["Detected", "Hunted Only", "Blind Spot"],
            "intel_count": [1, 1, 0],
            "incident_count": [1, 0, 0],
            "hunt_count": [0, 1, 0],
            "detection_count": [1, 0, 0],
            "technique_name": [None, None, None],
        }
    )


def test_coverage_heatmap_data_empty():
    result = coverage_heatmap_data(pd.DataFrame())
    assert result.empty


def test_coverage_heatmap_data_has_required_columns():
    result = coverage_heatmap_data(_make_coverage_df())
    assert set(["technique_id", "tactic", "coverage_status", "status_score"]).issubset(result.columns)


def test_coverage_heatmap_data_status_scores():
    result = coverage_heatmap_data(_make_coverage_df())
    scores = dict(zip(result["coverage_status"], result["status_score"]))
    assert scores["Detected"] == 3
    assert scores["Hunted Only"] == 2
    assert scores["Blind Spot"] == 0


def test_coverage_heatmap_data_sorted_by_tactic_then_technique():
    result = coverage_heatmap_data(_make_coverage_df())
    tactic_technique = list(zip(result["tactic"], result["technique_id"]))
    assert tactic_technique == sorted(tactic_technique)


# --- candidates_from_coverage ---

def _make_full_coverage_df(rows: list[dict]) -> pd.DataFrame:
    """Build a minimal coverage DataFrame for candidate tests."""
    defaults = {
        "technique_name": None,
        "tactic": "Unknown",
        "hunt_count": 0,
        "detection_count": 0,
    }
    records = [{**defaults, **r} for r in rows]
    return pd.DataFrame(records)


def test_candidates_from_coverage_empty():
    result = candidates_from_coverage(pd.DataFrame(), pd.DataFrame())
    assert result.empty
    assert list(result.columns) == RECOMMENDED_COLUMNS


def test_candidates_from_coverage_excludes_detected():
    df = _make_full_coverage_df([
        {"technique_id": "T1059.001", "intel_count": 2, "incident_count": 1, "coverage_status": "Detected"},
        {"technique_id": "T1566.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Intel Only"},
    ])
    result = candidates_from_coverage(df, pd.DataFrame())
    assert "T1059.001" not in result["technique_id"].values
    assert "T1566.001" in result["technique_id"].values


def test_candidates_from_coverage_all_detected_returns_empty():
    df = _make_full_coverage_df([
        {"technique_id": "T1059.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Detected"},
    ])
    result = candidates_from_coverage(df, pd.DataFrame())
    assert result.empty


def test_candidates_from_coverage_already_hunted_true_when_in_hunts():
    coverage = _make_full_coverage_df([
        {"technique_id": "T1566.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Intel Only"},
    ])
    hunts = pd.DataFrame({"technique_id": ["T1566.001"]})
    result = candidates_from_coverage(coverage, hunts)
    assert bool(result.iloc[0]["already_hunted"]) is True


def test_candidates_from_coverage_already_hunted_false_when_not_in_hunts():
    coverage = _make_full_coverage_df([
        {"technique_id": "T1566.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Intel Only"},
    ])
    result = candidates_from_coverage(coverage, pd.DataFrame())
    assert bool(result.iloc[0]["already_hunted"]) is False


def test_candidates_from_coverage_conforms_to_recommended_columns():
    df = _make_full_coverage_df([
        {"technique_id": "T1566.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Blind Spot"},
    ])
    result = candidates_from_coverage(df, pd.DataFrame())
    assert list(result.columns) == RECOMMENDED_COLUMNS


def test_candidates_from_coverage_blind_spot_with_signal_included():
    df = _make_full_coverage_df([
        {"technique_id": "T1003.001", "intel_count": 0, "incident_count": 0, "coverage_status": "Blind Spot"},
        {"technique_id": "T1566.001", "intel_count": 3, "incident_count": 2, "coverage_status": "Intel Only"},
    ])
    result = candidates_from_coverage(df, pd.DataFrame())
    assert len(result) == 2
    assert "T1003.001" in result["technique_id"].values
    assert "T1566.001" in result["technique_id"].values


def test_candidates_from_coverage_avg_confidence_is_zero():
    """avg_confidence must be 0.0 — no confidence source exists yet.
    This pins the honest-zero contract so callers never see fabricated metrics.
    """
    df = _make_full_coverage_df([
        {"technique_id": "T1566.001", "intel_count": 2, "incident_count": 1, "coverage_status": "Intel Only"},
    ])
    result = candidates_from_coverage(df, pd.DataFrame())
    assert result.iloc[0]["avg_confidence"] == 0.0


def test_candidates_from_coverage_hunts_df_missing_technique_id_column():
    """hunts_df with no technique_id column (e.g. empty normalize_hunts output)
    must not raise — all candidates should have already_hunted=False.
    """
    df = _make_full_coverage_df([
        {"technique_id": "T1566.001", "intel_count": 1, "incident_count": 0, "coverage_status": "Intel Only"},
    ])
    # Simulate normalize_hunts([]) output — empty DataFrame, no columns
    result = candidates_from_coverage(df, pd.DataFrame())
    assert bool(result.iloc[0]["already_hunted"]) is False
