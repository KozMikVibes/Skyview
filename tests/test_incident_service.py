from __future__ import annotations

import pandas as pd
import pytest

from services.incident_service import (
    avg_mttd,
    avg_mttr,
    closed_incidents,
    format_incident_dates,
    normalize_incidents,
    open_incidents,
    open_incidents_count,
    sort_incidents,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_incidents() -> list[dict]:
    return [
        {
            "id": "inc-001",
            "name": "Critical active",
            "severity": "critical",
            "status": "active",
            "created": "2024-01-15T10:30:00",
            "closed": None,
            "mttd_minutes": 5,
            "mttr_minutes": None,
        },
        {
            "id": "inc-002",
            "name": "High active",
            "severity": "high",
            "status": "active",
            "created": "2024-01-15T08:00:00",
            "closed": None,
            "mttd_minutes": 10,
            "mttr_minutes": None,
        },
        {
            "id": "inc-003",
            "name": "Medium closed",
            "severity": "medium",
            "status": "closed",
            "created": "2024-01-14T06:00:00",
            "closed": "2024-01-14T08:00:00",
            "mttd_minutes": 8,
            "mttr_minutes": 120,
        },
        {
            "id": "inc-004",
            "name": "Low closed",
            "severity": "low",
            "status": "closed",
            "created": "2024-01-13T12:00:00",
            "closed": "2024-01-13T14:00:00",
            "mttd_minutes": 15,
            "mttr_minutes": 60,
        },
    ]


# ---------------------------------------------------------------------------
# normalize_incidents
# ---------------------------------------------------------------------------

def test_normalize_incidents_adds_missing_columns():
    df = normalize_incidents([{"id": "x", "name": "test"}])
    assert "severity" in df.columns
    assert "mttr_minutes" in df.columns


def test_normalize_incidents_empty():
    df = normalize_incidents([])
    assert df.empty


# ---------------------------------------------------------------------------
# open_incidents / closed_incidents
# ---------------------------------------------------------------------------

def test_open_incidents_returns_non_closed():
    df = normalize_incidents(_make_incidents())
    result = open_incidents(df)
    assert len(result) == 2
    assert all(result["status"].str.lower() != "closed")


def test_closed_incidents_returns_only_closed():
    df = normalize_incidents(_make_incidents())
    result = closed_incidents(df)
    assert len(result) == 2
    assert all(result["status"].str.lower() == "closed")


def test_open_incidents_empty_df():
    result = open_incidents(pd.DataFrame())
    assert result.empty


def test_closed_incidents_empty_df():
    result = closed_incidents(pd.DataFrame())
    assert result.empty


# ---------------------------------------------------------------------------
# open_incidents_count
# ---------------------------------------------------------------------------

def test_open_incidents_count():
    df = normalize_incidents(_make_incidents())
    assert open_incidents_count(df) == 2


def test_open_incidents_count_empty():
    assert open_incidents_count(pd.DataFrame()) == 0


# ---------------------------------------------------------------------------
# sort_incidents
# ---------------------------------------------------------------------------

def test_sort_incidents_critical_first():
    df = normalize_incidents(_make_incidents())
    result = sort_incidents(df)
    assert result.iloc[0]["severity"].lower() == "critical"


def test_sort_incidents_severity_order():
    df = normalize_incidents(_make_incidents())
    result = sort_incidents(df)
    severities = result["severity"].str.lower().tolist()
    order = ["critical", "high", "medium", "low"]
    positions = [order.index(s) for s in severities if s in order]
    assert positions == sorted(positions)


def test_sort_incidents_empty():
    result = sort_incidents(pd.DataFrame())
    assert result.empty


# ---------------------------------------------------------------------------
# format_incident_dates
# ---------------------------------------------------------------------------

def test_format_incident_dates_formats_created():
    df = normalize_incidents(_make_incidents())
    result = format_incident_dates(df)
    # Should be YYYY-MM-DD HH:MM format (no seconds)
    val = result["created"].dropna().iloc[0]
    assert len(val) == 16  # "2024-01-15 10:30"
    assert "T" not in val


def test_format_incident_dates_handles_null_closed():
    df = normalize_incidents(_make_incidents())
    result = format_incident_dates(df)
    # NaT should become NaN/None string — just check it doesn't raise
    assert "closed" in result.columns


def test_format_incident_dates_empty():
    result = format_incident_dates(pd.DataFrame())
    assert result.empty


# ---------------------------------------------------------------------------
# avg_mttr — must only use closed incidents (those with mttr_minutes set)
# ---------------------------------------------------------------------------

def test_avg_mttr_only_counts_closed():
    df = normalize_incidents(_make_incidents())
    # Only inc-003 (120) and inc-004 (60) have mttr_minutes; open ones are None
    assert avg_mttr(df) == pytest.approx(90.0)


def test_avg_mttr_empty():
    assert avg_mttr(pd.DataFrame()) == 0.0


def test_avg_mttr_all_none():
    df = normalize_incidents([{"id": "x", "mttr_minutes": None}])
    assert avg_mttr(df) == 0.0


# ---------------------------------------------------------------------------
# avg_mttd
# ---------------------------------------------------------------------------

def test_avg_mttd_all_incidents():
    df = normalize_incidents(_make_incidents())
    # 5 + 10 + 8 + 15 = 38 / 4 = 9.5
    assert avg_mttd(df) == pytest.approx(9.5)


def test_avg_mttd_empty():
    assert avg_mttd(pd.DataFrame()) == 0.0
