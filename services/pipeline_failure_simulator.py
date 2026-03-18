from __future__ import annotations

"""Synthetic automation health record generator for the Stress-Test Framework.

All functions are pure data factories — no imports from integrations/ and no
session state reads or writes.  Every scenario is deterministic.
"""

from typing import Any

SUPPORTED_PIPELINE_SCENARIOS: list[str] = [
    "xsoar_sync_failed",
    "opencti_stale",
    "threat_feed_upstream_error",
    "dashboard_cache_stale",
    "mixed_degradation",
    "all_healthy",
]

# Timestamps used to produce deterministic freshness states.
# "recent" is within any reasonable threshold; "stale" is far in the past.
_RECENT = "2026-03-17T11:50:00+00:00"
_STALE = "2026-03-16T08:00:00+00:00"   # >24 h ago


def _make_job(
    job_name: str,
    source_system: str,
    status: str,
    last_run: str,
    last_success: str | None = None,
    duration_seconds: float = 30.0,
    records_processed: int = 100,
    errors: str | None = None,
    freshness_threshold_minutes: int = 60,
) -> dict[str, Any]:
    """Build a single synthetic job health record with all HEALTH_COLUMNS fields."""
    return {
        "job_name": job_name,
        "source_system": source_system,
        "status": status,
        "last_run": last_run,
        "last_success": last_success or last_run,
        "duration_seconds": duration_seconds,
        "records_processed": records_processed,
        "errors": errors,
        "freshness_threshold_minutes": freshness_threshold_minutes,
    }


def simulate_pipeline_failures() -> list[dict[str, Any]]:
    """Return a default set of synthetic job health dicts (mixed states)."""
    return [
        _make_job("xsoar-incident-sync", "XSOAR", "failed", _RECENT,
                  errors="Connection timeout after 30s"),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _RECENT),
        _make_job("threat-feed-ingest", "ThreatFeed", "success", _STALE,
                  freshness_threshold_minutes=60),
    ]


def _scenario_xsoar_sync_failed() -> list[dict[str, Any]]:
    return [
        _make_job("xsoar-incident-sync", "XSOAR", "failed", _RECENT,
                  errors="Authentication failure — API key rejected"),
        _make_job("xsoar-alert-pull", "XSOAR", "failed", _RECENT,
                  errors="Upstream XSOAR unreachable"),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _RECENT),
        _make_job("threat-feed-ingest", "ThreatFeed", "success", _RECENT),
    ]


def _scenario_opencti_stale() -> list[dict[str, Any]]:
    return [
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _STALE,
                  freshness_threshold_minutes=60),
        _make_job("opencti-report-sync", "OpenCTI", "success", _STALE,
                  freshness_threshold_minutes=60),
        _make_job("xsoar-incident-sync", "XSOAR", "success", _RECENT),
    ]


def _scenario_threat_feed_upstream_error() -> list[dict[str, Any]]:
    return [
        _make_job("threat-feed-ingest", "ThreatFeed", "failed", _RECENT,
                  errors="Upstream feed returned HTTP 503"),
        _make_job("threat-feed-enrich", "ThreatFeed", "failed", _RECENT,
                  errors="Dependency on threat-feed-ingest failed"),
        _make_job("xsoar-incident-sync", "XSOAR", "success", _RECENT),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _RECENT),
    ]


def _scenario_dashboard_cache_stale() -> list[dict[str, Any]]:
    return [
        _make_job("dashboard-cache-refresh", "Dashboard", "success", _STALE,
                  freshness_threshold_minutes=30),
        _make_job("xsoar-incident-sync", "XSOAR", "success", _RECENT),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _RECENT),
    ]


def _scenario_mixed_degradation() -> list[dict[str, Any]]:
    """At least one failed job and at least one stale job."""
    return [
        _make_job("xsoar-incident-sync", "XSOAR", "failed", _RECENT,
                  errors="XSOAR sync failed — partial data"),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _STALE,
                  freshness_threshold_minutes=60),
        _make_job("threat-feed-ingest", "ThreatFeed", "success", _RECENT),
        _make_job("dashboard-cache-refresh", "Dashboard", "success", _RECENT),
    ]


def _scenario_all_healthy() -> list[dict[str, Any]]:
    return [
        _make_job("xsoar-incident-sync", "XSOAR", "success", _RECENT, errors=None),
        _make_job("xsoar-alert-pull", "XSOAR", "success", _RECENT, errors=None),
        _make_job("opencti-indicator-pull", "OpenCTI", "success", _RECENT, errors=None),
        _make_job("opencti-report-sync", "OpenCTI", "success", _RECENT, errors=None),
        _make_job("threat-feed-ingest", "ThreatFeed", "success", _RECENT, errors=None),
        _make_job("dashboard-cache-refresh", "Dashboard", "success", _RECENT, errors=None),
    ]


_SCENARIO_DISPATCH: dict[str, Any] = {
    "xsoar_sync_failed": _scenario_xsoar_sync_failed,
    "opencti_stale": _scenario_opencti_stale,
    "threat_feed_upstream_error": _scenario_threat_feed_upstream_error,
    "dashboard_cache_stale": _scenario_dashboard_cache_stale,
    "mixed_degradation": _scenario_mixed_degradation,
    "all_healthy": _scenario_all_healthy,
}


def inject_pipeline_scenario(name: str) -> list[dict[str, Any]]:
    """Return synthetic job health records for the named pipeline scenario.

    Raises ValueError for unsupported scenario names.
    Supported: xsoar_sync_failed, opencti_stale, threat_feed_upstream_error,
               dashboard_cache_stale, mixed_degradation, all_healthy
    """
    if name not in _SCENARIO_DISPATCH:
        raise ValueError(
            f"Unsupported scenario: '{name}'. "
            f"Supported scenarios: {SUPPORTED_PIPELINE_SCENARIOS}"
        )
    return _SCENARIO_DISPATCH[name]()
