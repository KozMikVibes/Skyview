from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from services.pipeline_failure_simulator import (
    SUPPORTED_PIPELINE_SCENARIOS,
    inject_pipeline_scenario,
    simulate_pipeline_failures,
)
from services.automation_health_service import HEALTH_COLUMNS, normalize_jobs

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _all_health_columns_present(record: dict) -> bool:
    return all(f in record for f in HEALTH_COLUMNS)


def _statuses(records: list[dict]) -> list[str]:
    return [r["status"] for r in records]


def _health_categories(records: list[dict]) -> list[str]:
    return [str(r.get("health_category", "")) for r in records]


# ---------------------------------------------------------------------------
# simulate_pipeline_failures (default)
# ---------------------------------------------------------------------------

class TestSimulatePipelineFailures:
    def test_returns_list(self):
        result = simulate_pipeline_failures()
        assert isinstance(result, list)

    def test_returns_at_least_one_record(self):
        assert len(simulate_pipeline_failures()) >= 1

    def test_all_health_columns_present(self):
        for record in simulate_pipeline_failures():
            assert _all_health_columns_present(record)

    def test_normalize_jobs_compatible(self):
        df = normalize_jobs(simulate_pipeline_failures())
        for col in HEALTH_COLUMNS:
            assert col in df.columns


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — all_healthy
# ---------------------------------------------------------------------------

class TestScenarioAllHealthy:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("all_healthy")) >= 1

    def test_all_status_success(self):
        for record in inject_pipeline_scenario("all_healthy"):
            assert record["status"] == "success"

    def test_all_errors_null(self):
        for record in inject_pipeline_scenario("all_healthy"):
            assert record["errors"] is None

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("all_healthy"):
            assert _all_health_columns_present(record)

    def test_normalize_jobs_compatible(self):
        df = normalize_jobs(inject_pipeline_scenario("all_healthy"))
        for col in HEALTH_COLUMNS:
            assert col in df.columns


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — xsoar_sync_failed
# ---------------------------------------------------------------------------

class TestScenarioXsoarSyncFailed:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("xsoar_sync_failed")) >= 1

    def test_has_xsoar_failed_record(self):
        records = inject_pipeline_scenario("xsoar_sync_failed")
        xsoar_failed = [
            r for r in records
            if r["source_system"] == "XSOAR" and r["status"] == "failed"
        ]
        assert len(xsoar_failed) >= 1

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("xsoar_sync_failed"):
            assert _all_health_columns_present(record)


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — opencti_stale
# ---------------------------------------------------------------------------

class TestScenarioOpenCtiStale:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("opencti_stale")) >= 1

    def test_has_opencti_record(self):
        records = inject_pipeline_scenario("opencti_stale")
        assert any(r["source_system"] == "OpenCTI" for r in records)

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("opencti_stale"):
            assert _all_health_columns_present(record)


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — threat_feed_upstream_error
# ---------------------------------------------------------------------------

class TestScenarioThreatFeedUpstreamError:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("threat_feed_upstream_error")) >= 1

    def test_has_failed_threat_feed_record(self):
        records = inject_pipeline_scenario("threat_feed_upstream_error")
        failed = [r for r in records if r["status"] == "failed"]
        assert len(failed) >= 1

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("threat_feed_upstream_error"):
            assert _all_health_columns_present(record)


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — dashboard_cache_stale
# ---------------------------------------------------------------------------

class TestScenarioDashboardCacheStale:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("dashboard_cache_stale")) >= 1

    def test_has_dashboard_record(self):
        records = inject_pipeline_scenario("dashboard_cache_stale")
        assert any(r["source_system"] == "Dashboard" for r in records)

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("dashboard_cache_stale"):
            assert _all_health_columns_present(record)


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — mixed_degradation
# ---------------------------------------------------------------------------

class TestScenarioMixedDegradation:
    def test_returns_records(self):
        assert len(inject_pipeline_scenario("mixed_degradation")) >= 1

    def test_has_at_least_one_failed(self):
        records = inject_pipeline_scenario("mixed_degradation")
        assert any(r["status"] == "failed" for r in records)

    def test_has_at_least_one_stale_last_run(self):
        # A stale record has last_run far in the past relative to its threshold.
        records = inject_pipeline_scenario("mixed_degradation")
        # The stale record uses _STALE timestamp ("2026-03-16T08:00:00+00:00")
        assert any("2026-03-16" in str(r.get("last_run", "")) for r in records)

    def test_all_health_columns_present(self):
        for record in inject_pipeline_scenario("mixed_degradation"):
            assert _all_health_columns_present(record)


# ---------------------------------------------------------------------------
# inject_pipeline_scenario — unsupported name
# ---------------------------------------------------------------------------

class TestInjectPipelineScenarioUnsupported:
    def test_raises_value_error(self):
        with pytest.raises(ValueError, match="Unsupported scenario"):
            inject_pipeline_scenario("not_a_real_scenario")

    def test_error_message_lists_supported(self):
        with pytest.raises(ValueError) as exc_info:
            inject_pipeline_scenario("bogus")
        assert "all_healthy" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Property 5: simulated job field completeness
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 5: simulated job field completeness
@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))
@settings(max_examples=100)
def test_simulated_job_field_completeness(name: str) -> None:
    for record in inject_pipeline_scenario(name):
        for col in HEALTH_COLUMNS:
            assert col in record, f"Missing HEALTH_COLUMNS field '{col}' in scenario '{name}'"


# ---------------------------------------------------------------------------
# Property 6: simulated job contract compatibility
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 6: simulated job contract compatibility
@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))
@settings(max_examples=100)
def test_simulated_job_contract_compatibility(name: str) -> None:
    df = normalize_jobs(inject_pipeline_scenario(name))
    for col in HEALTH_COLUMNS:
        assert col in df.columns, f"normalize_jobs missing column '{col}' for scenario '{name}'"


# ---------------------------------------------------------------------------
# Property 7: unsupported pipeline scenario raises ValueError
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 7: unsupported pipeline scenario raises ValueError
@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_PIPELINE_SCENARIOS))
@settings(max_examples=100)
def test_unsupported_pipeline_scenario_raises(name: str) -> None:
    with pytest.raises(ValueError):
        inject_pipeline_scenario(name)


# ---------------------------------------------------------------------------
# Property 8: all_healthy scenario invariant
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 8: all_healthy scenario invariant
def test_all_healthy_invariant() -> None:
    for record in inject_pipeline_scenario("all_healthy"):
        assert record["status"] == "success"
        assert record["errors"] is None


# ---------------------------------------------------------------------------
# Property 9: scenario repeatability
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 9: scenario repeatability
@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))
@settings(max_examples=100)
def test_scenario_repeatability(name: str) -> None:
    first = inject_pipeline_scenario(name)
    second = inject_pipeline_scenario(name)
    assert first == second
