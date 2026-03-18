from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd

from services.automation_health_service import (
    HEALTH_COLUMNS,
    STALE_THRESHOLD_HOURS,
    classify_freshness,
    classify_health,
    enrich_health,
    failed_jobs,
    health_summary,
    last_global_sync,
    normalize_jobs,
    source_summary,
    stale_jobs,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _hours_ago_iso(hours: float) -> str:
    return (datetime.now(tz=timezone.utc) - timedelta(hours=hours)).isoformat()


def _minutes_ago_iso(minutes: float) -> str:
    return (datetime.now(tz=timezone.utc) - timedelta(minutes=minutes)).isoformat()


def _job(**kwargs) -> pd.Series:
    """Build a minimal job row with sensible defaults."""
    defaults = {
        "job_name": "test-job",
        "source_system": "TestSystem",
        "status": "success",
        "last_run": _hours_ago_iso(1),
        "last_success": _hours_ago_iso(1),
        "duration_seconds": 10,
        "records_processed": 100,
        "errors": None,
        "freshness_threshold_minutes": None,
        # freshness_status is a derived field; tests that call classify_health
        # directly must set it explicitly.
        "freshness_status": None,
    }
    defaults.update(kwargs)
    return pd.Series(defaults)


def _enriched_df(rows: list[dict]) -> pd.DataFrame:
    """Normalize and enrich a list of raw job dicts."""
    return enrich_health(pd.DataFrame(rows))


# ---------------------------------------------------------------------------
# normalize_jobs
# ---------------------------------------------------------------------------

def test_normalize_jobs_empty():
    df = normalize_jobs([])
    assert df.empty


def test_normalize_jobs_fills_missing_columns():
    df = normalize_jobs([{"job_name": "sync", "source_system": "OpenCTI"}])
    for col in HEALTH_COLUMNS:
        assert col in df.columns


def test_normalize_jobs_preserves_present_values():
    df = normalize_jobs([{"job_name": "sync", "status": "success", "records_processed": 42}])
    assert df.iloc[0]["job_name"] == "sync"
    assert df.iloc[0]["status"] == "success"
    assert df.iloc[0]["records_processed"] == 42


def test_normalize_jobs_adds_extended_schema_fields():
    df = normalize_jobs([{"job_name": "sync"}])
    assert "last_success" in df.columns
    assert "freshness_threshold_minutes" in df.columns


def test_normalize_jobs_does_not_include_derived_fields():
    # freshness_status and health_status are derived by enrich_health, not normalize_jobs
    df = normalize_jobs([{"job_name": "sync"}])
    assert "freshness_status" not in df.columns
    assert "health_status" not in df.columns
    assert "health_category" not in df.columns


# ---------------------------------------------------------------------------
# classify_freshness
# ---------------------------------------------------------------------------

def test_classify_freshness_fresh_within_default_threshold():
    row = _job(last_run=_hours_ago_iso(1), freshness_threshold_minutes=None)
    assert classify_freshness(row) == "Fresh"


def test_classify_freshness_stale_beyond_default_threshold():
    row = _job(last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 1), freshness_threshold_minutes=None)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_fresh_with_custom_threshold():
    # 60-minute threshold, last run 30 minutes ago → Fresh
    row = _job(last_run=_minutes_ago_iso(30), freshness_threshold_minutes=60)
    assert classify_freshness(row) == "Fresh"


def test_classify_freshness_stale_with_custom_threshold():
    # 10-minute threshold, last run 20 minutes ago → Stale
    row = _job(last_run=_minutes_ago_iso(20), freshness_threshold_minutes=10)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_stale_when_last_run_none():
    row = _job(last_run=None, freshness_threshold_minutes=None)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_stale_when_last_run_nat():
    row = _job(last_run=pd.NaT, freshness_threshold_minutes=None)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_stale_when_last_run_unparseable():
    # An unparseable string should be treated as missing → Stale
    row = _job(last_run="not-a-date", freshness_threshold_minutes=None)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_at_boundary_is_fresh():
    # Use a generous threshold so test execution time doesn't flip the result.
    # last run 5 minutes ago, threshold 60 minutes → well within → Fresh
    row = _job(last_run=_minutes_ago_iso(5), freshness_threshold_minutes=60)
    assert classify_freshness(row) == "Fresh"


def test_classify_freshness_clearly_beyond_boundary_is_stale():
    # last run 120 minutes ago, threshold 60 minutes → clearly Stale
    row = _job(last_run=_minutes_ago_iso(120), freshness_threshold_minutes=60)
    assert classify_freshness(row) == "Stale"


def test_classify_freshness_invalid_threshold_falls_back_to_default():
    # Non-numeric threshold → falls back to STALE_THRESHOLD_HOURS * 60
    row = _job(last_run=_hours_ago_iso(1), freshness_threshold_minutes="bad")
    assert classify_freshness(row) == "Fresh"


# ---------------------------------------------------------------------------
# classify_health
# ---------------------------------------------------------------------------

def test_classify_health_failed_when_status_failed():
    row = _job(status="failed", errors=None, freshness_status="Fresh")
    assert classify_health(row) == "Failed"


def test_classify_health_failed_when_errors_present():
    row = _job(status="success", errors="Connection timeout", freshness_status="Fresh")
    assert classify_health(row) == "Failed"


def test_classify_health_failed_errors_takes_priority_over_stale():
    row = _job(status="success", errors="Redis refused", freshness_status="Stale")
    assert classify_health(row) == "Failed"


def test_classify_health_stale_when_freshness_stale():
    row = _job(status="success", errors=None, freshness_status="Stale")
    assert classify_health(row) == "Stale"


def test_classify_health_healthy_when_fresh_success_no_errors():
    row = _job(status="success", errors=None, freshness_status="Fresh")
    assert classify_health(row) == "Healthy"


def test_classify_health_unknown_when_status_none():
    row = _job(status=None, errors=None, freshness_status="Fresh")
    assert classify_health(row) == "Unknown"


def test_classify_health_unknown_when_status_unrecognised():
    row = _job(status="pending", errors=None, freshness_status="Fresh")
    assert classify_health(row) == "Unknown"


def test_classify_health_empty_errors_string_not_treated_as_error():
    row = _job(status="success", errors="", freshness_status="Fresh")
    assert classify_health(row) == "Healthy"


def test_classify_health_none_string_errors_not_treated_as_error():
    row = _job(status="success", errors="none", freshness_status="Fresh")
    assert classify_health(row) == "Healthy"


def test_classify_health_errors_float_nan_not_treated_as_error():
    row = _job(status="success", errors=float("nan"), freshness_status="Fresh")
    assert classify_health(row) == "Healthy"


def test_classify_health_errors_pd_na_not_treated_as_error():
    row = _job(status="success", errors=pd.NA, freshness_status="Fresh")
    assert classify_health(row) == "Healthy"


# ---------------------------------------------------------------------------
# enrich_health
# ---------------------------------------------------------------------------

def test_enrich_health_empty_df():
    result = enrich_health(pd.DataFrame())
    assert result.empty
    assert "freshness_status" in result.columns
    assert "health_category" in result.columns
    assert "health_status" in result.columns


def test_enrich_health_adds_all_derived_columns():
    df = pd.DataFrame([_job().to_dict()])
    result = enrich_health(df)
    assert "freshness_status" in result.columns
    assert "health_category" in result.columns
    assert "health_status" in result.columns


def test_enrich_health_does_not_mutate_input():
    df = pd.DataFrame([_job().to_dict()])
    _ = enrich_health(df)
    assert "health_category" not in df.columns


def test_enrich_health_overwrites_existing_freshness_status():
    # Pre-existing freshness_status on the input row must be overwritten
    df = pd.DataFrame([_job(freshness_status="Fresh", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 5)).to_dict()])
    result = enrich_health(df)
    assert result.iloc[0]["freshness_status"] == "Stale"


def test_enrich_health_health_status_mirrors_health_category():
    df = pd.DataFrame([_job().to_dict()])
    result = enrich_health(df)
    assert list(result["health_status"]) == list(result["health_category"])


def test_enrich_health_correct_categories():
    rows = [
        _job(status="success", last_run=_hours_ago_iso(1), errors=None, freshness_threshold_minutes=120).to_dict(),
        _job(status="failed", last_run=_hours_ago_iso(1), errors=None, freshness_threshold_minutes=120).to_dict(),
        _job(status="success", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 5), errors=None, freshness_threshold_minutes=None).to_dict(),
        _job(status=None, last_run=_hours_ago_iso(1), errors=None, freshness_threshold_minutes=120).to_dict(),
    ]
    result = enrich_health(pd.DataFrame(rows))
    cats = list(result["health_category"])
    assert cats[0] == "Healthy"
    assert cats[1] == "Failed"
    assert cats[2] == "Stale"
    assert cats[3] == "Unknown"


# ---------------------------------------------------------------------------
# health_summary
# ---------------------------------------------------------------------------

def test_health_summary_empty():
    result = health_summary(pd.DataFrame())
    assert result["total"] == 0
    assert result["Healthy"] == 0
    assert result["Stale"] == 0
    assert result["Failed"] == 0
    assert result["Unknown"] == 0


def test_health_summary_counts():
    df = pd.DataFrame({"health_category": ["Healthy", "Healthy", "Failed", "Stale", "Unknown"]})
    result = health_summary(df)
    assert result["Healthy"] == 2
    assert result["Failed"] == 1
    assert result["Stale"] == 1
    assert result["Unknown"] == 1
    assert result["total"] == 5


def test_health_summary_missing_column():
    df = pd.DataFrame({"job_name": ["job-1"]})
    result = health_summary(df)
    assert result["total"] == 0


# ---------------------------------------------------------------------------
# failed_jobs
# ---------------------------------------------------------------------------

def test_failed_jobs_returns_only_failed():
    df = _enriched_df([
        _job(status="failed", freshness_threshold_minutes=120).to_dict(),
        _job(status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
    ])
    result = failed_jobs(df)
    assert list(result["health_category"]) == ["Failed"]


def test_failed_jobs_sorted_oldest_first():
    df = _enriched_df([
        _job(job_name="newer", status="failed", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
        _job(job_name="older", status="failed", last_run=_hours_ago_iso(5), freshness_threshold_minutes=120).to_dict(),
    ])
    result = failed_jobs(df)
    assert result.iloc[0]["job_name"] == "older"


def test_failed_jobs_empty_df():
    result = failed_jobs(pd.DataFrame())
    assert result.empty


def test_failed_jobs_no_failures():
    df = _enriched_df([_job(status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict()])
    result = failed_jobs(df)
    assert result.empty


# ---------------------------------------------------------------------------
# stale_jobs
# ---------------------------------------------------------------------------

def test_stale_jobs_returns_only_stale():
    df = _enriched_df([
        _job(status="success", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 5), freshness_threshold_minutes=None).to_dict(),
        _job(status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
    ])
    result = stale_jobs(df)
    assert list(result["health_category"]) == ["Stale"]


def test_stale_jobs_sorted_oldest_first():
    df = _enriched_df([
        _job(job_name="less-stale", status="success", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 2), freshness_threshold_minutes=None).to_dict(),
        _job(job_name="more-stale", status="success", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 10), freshness_threshold_minutes=None).to_dict(),
    ])
    result = stale_jobs(df)
    assert result.iloc[0]["job_name"] == "more-stale"


def test_stale_jobs_null_last_run_included():
    df = _enriched_df([_job(status="success", last_run=None, freshness_threshold_minutes=None).to_dict()])
    result = stale_jobs(df)
    assert len(result) == 1


def test_stale_jobs_empty_df():
    result = stale_jobs(pd.DataFrame())
    assert result.empty


# ---------------------------------------------------------------------------
# source_summary
# ---------------------------------------------------------------------------

def test_source_summary_empty():
    result = source_summary(pd.DataFrame())
    assert result.empty
    assert "source_system" in result.columns


def test_source_summary_one_row_per_source():
    df = _enriched_df([
        _job(job_name="a", source_system="OpenCTI", status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
        _job(job_name="b", source_system="OpenCTI", status="failed", last_run=_hours_ago_iso(2), freshness_threshold_minutes=120).to_dict(),
        _job(job_name="c", source_system="XSOAR", status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
    ])
    result = source_summary(df)
    assert len(result) == 2
    assert set(result["source_system"]) == {"OpenCTI", "XSOAR"}


def test_source_summary_counts_per_category():
    df = _enriched_df([
        _job(job_name="a", source_system="OpenCTI", status="success", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
        _job(job_name="b", source_system="OpenCTI", status="failed", last_run=_hours_ago_iso(2), freshness_threshold_minutes=120).to_dict(),
        _job(job_name="c", source_system="OpenCTI", status="success", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 5), freshness_threshold_minutes=None).to_dict(),
    ])
    result = source_summary(df)
    row = result[result["source_system"] == "OpenCTI"].iloc[0]
    assert row["total"] == 3
    assert row["Healthy"] == 1
    assert row["Failed"] == 1
    assert row["Stale"] == 1


def test_source_summary_stalest_source_first():
    df = _enriched_df([
        _job(source_system="Fresh", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
        _job(source_system="Stale", last_run=_hours_ago_iso(STALE_THRESHOLD_HOURS + 10), freshness_threshold_minutes=None).to_dict(),
    ])
    result = source_summary(df)
    assert result.iloc[0]["source_system"] == "Stale"


def test_source_summary_source_with_all_null_last_run():
    # A source whose only job has no last_run should appear first (null sorts first)
    df = _enriched_df([
        _job(source_system="NoRun", last_run=None, freshness_threshold_minutes=None).to_dict(),
        _job(source_system="HasRun", last_run=_hours_ago_iso(1), freshness_threshold_minutes=120).to_dict(),
    ])
    result = source_summary(df)
    assert result.iloc[0]["source_system"] == "NoRun"


# ---------------------------------------------------------------------------
# last_global_sync
# ---------------------------------------------------------------------------

def test_last_global_sync_empty_df():
    assert last_global_sync(pd.DataFrame()) is None


def test_last_global_sync_all_null():
    df = pd.DataFrame({"last_run": [None, None]})
    assert last_global_sync(df) is None


def test_last_global_sync_returns_most_recent():
    recent = _hours_ago_iso(1)
    old = _hours_ago_iso(10)
    df = pd.DataFrame({"last_run": [old, recent, None]})
    result = last_global_sync(df)
    assert result is not None
    expected = datetime.fromisoformat(recent).replace(tzinfo=timezone.utc)
    # Allow 2-second tolerance for test execution time
    assert abs((result - expected).total_seconds()) < 2


def test_last_global_sync_returns_utc_aware():
    df = pd.DataFrame({"last_run": [_hours_ago_iso(1)]})
    result = last_global_sync(df)
    assert result is not None
    assert result.tzinfo is not None


def test_last_global_sync_single_null_entry():
    df = pd.DataFrame({"last_run": [None]})
    assert last_global_sync(df) is None
