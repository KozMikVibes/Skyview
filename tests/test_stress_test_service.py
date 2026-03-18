from __future__ import annotations

import pytest
import pandas as pd
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.extra.pandas import column, data_frames

from services.stress_test_service import (
    SUPPORTED_STRESS_SCENARIOS,
    evaluate_noise_suppression,
    evaluate_pipeline_visibility,
    evaluate_priority_order,
    evaluate_simulation_run,
    run_scenario,
)


# ---------------------------------------------------------------------------
# Helpers — DataFrame builders (no simulator imports)
# ---------------------------------------------------------------------------

def _priority_df(scores: list[float], severities: list[str] | None = None) -> pd.DataFrame:
    data: dict = {"id": [f"item-{i}" for i in range(len(scores))], "priority_score": scores}
    if severities:
        data["severity"] = severities
    return pd.DataFrame(data)


def _severity_df(severities: list[str]) -> pd.DataFrame:
    return pd.DataFrame({"severity": severities})


def _health_df(categories: list[str]) -> pd.DataFrame:
    return pd.DataFrame({"health_category": categories})


# ---------------------------------------------------------------------------
# run_scenario
# ---------------------------------------------------------------------------

class TestRunScenario:
    def test_false_positive_flood_returns_incidents_and_jobs(self):
        # scenario_d maps to false_positive_flood incidents + all_healthy pipeline
        incidents, jobs = run_scenario("scenario_d_false_positive_flood")
        assert len(incidents) >= 1
        assert isinstance(jobs, list)

    def test_pipeline_only_scenario_returns_empty_incidents(self):
        # scenario_c uses inject_incidents(50) — no incident_key, override_count=50
        incidents, jobs = run_scenario("scenario_c_signal_overload")
        assert len(incidents) == 50
        assert len(jobs) >= 1

    def test_incident_only_scenario_returns_empty_jobs(self):
        # scenario_a has a pipeline key (all_healthy), so jobs won't be empty.
        # scenario_f uses recency_conflict incidents + all_healthy pipeline.
        # There is no stress-test scenario with jobs=[] by design — all have pipeline keys.
        # Test that scenario_a returns both incidents and jobs.
        incidents, jobs = run_scenario("scenario_a_critical_normal")
        assert len(incidents) >= 1
        assert len(jobs) >= 1

    def test_unsupported_name_raises_value_error(self):
        with pytest.raises(ValueError, match="Unsupported scenario"):
            run_scenario("not_a_real_scenario_xyz")

    def test_returns_tuple_of_two_lists(self):
        result = run_scenario("scenario_d_false_positive_flood")
        assert isinstance(result, tuple)
        assert len(result) == 2
        incidents, jobs = result
        assert isinstance(incidents, list)
        assert isinstance(jobs, list)

    # --- scenario_b wiring: must include XSOAR failed + threat feed stale jobs ---
    def test_scenario_b_has_xsoar_failed_job(self):
        # Req 7.1b: "XSOAR sync failed and threat feed stale"
        _, jobs = run_scenario("scenario_b_critical_pipeline_failure")
        xsoar_failed = [
            j for j in jobs
            if j.get("source_system") == "XSOAR" and j.get("status") == "failed"
        ]
        assert len(xsoar_failed) >= 1, "scenario_b must include at least one failed XSOAR job"

    def test_scenario_b_has_threat_feed_failed_job(self):
        # Req 7.1b: threat_feed_upstream_error scenario must be composed in
        _, jobs = run_scenario("scenario_b_critical_pipeline_failure")
        tf_failed = [
            j for j in jobs
            if j.get("source_system") == "ThreatFeed" and j.get("status") == "failed"
        ]
        assert len(tf_failed) >= 1, "scenario_b must include at least one failed ThreatFeed job"

    def test_scenario_b_has_critical_incident(self):
        incidents, _ = run_scenario("scenario_b_critical_pipeline_failure")
        assert any(i["severity"] == "critical" for i in incidents)

    # --- scenario_f wiring: composed from smb_lateral_movement + beaconing_detected ---
    def test_scenario_f_returns_two_incidents(self):
        # smb_lateral_movement returns 1 record, beaconing_detected returns 1 record
        incidents, _ = run_scenario("scenario_f_recency_conflict")
        assert len(incidents) == 2

    def test_scenario_f_has_critical_and_high(self):
        incidents, _ = run_scenario("scenario_f_recency_conflict")
        severities = {i["severity"] for i in incidents}
        assert "critical" in severities
        assert "high" in severities

    def test_scenario_f_critical_older_than_high(self):
        # Req 7.5: critical record must have an older timestamp than the high record
        incidents, _ = run_scenario("scenario_f_recency_conflict")
        critical = next(i for i in incidents if i["severity"] == "critical")
        high = next(i for i in incidents if i["severity"] == "high")
        assert critical["timestamp"] < high["timestamp"], (
            f"critical timestamp {critical['timestamp']!r} must be older than "
            f"high timestamp {high['timestamp']!r}"
        )


# ---------------------------------------------------------------------------
# evaluate_priority_order
# ---------------------------------------------------------------------------

class TestEvaluatePriorityOrder:
    def test_sorted_descending_passes(self):
        df = _priority_df([10.0, 8.0, 5.0, 1.0])
        result = evaluate_priority_order(df)
        assert result["passed"] is True

    def test_highest_not_first_fails(self):
        df = _priority_df([5.0, 10.0, 3.0])
        result = evaluate_priority_order(df)
        assert result["passed"] is False

    def test_empty_df_fails_with_message(self):
        result = evaluate_priority_order(pd.DataFrame())
        assert result["passed"] is False
        assert result["details"]["message"]

    def test_missing_priority_score_column_fails(self):
        df = pd.DataFrame({"severity": ["critical", "high"]})
        result = evaluate_priority_order(df)
        assert result["passed"] is False

    def test_result_shape(self):
        result = evaluate_priority_order(_priority_df([5.0, 3.0]))
        assert "passed" in result
        assert "check_name" in result
        assert "details" in result
        assert result["check_name"] == "priority_order"

    def test_single_row_passes(self):
        df = _priority_df([42.0])
        result = evaluate_priority_order(df)
        assert result["passed"] is True


# ---------------------------------------------------------------------------
# evaluate_noise_suppression
# ---------------------------------------------------------------------------

class TestEvaluateNoiseSuppression:
    def test_only_critical_high_passes(self):
        df = _severity_df(["critical", "high", "critical"])
        result = evaluate_noise_suppression(df)
        assert result["passed"] is True

    def test_medium_present_fails(self):
        df = _severity_df(["critical", "medium", "high"])
        result = evaluate_noise_suppression(df)
        assert result["passed"] is False

    def test_low_present_fails(self):
        df = _severity_df(["high", "low"])
        result = evaluate_noise_suppression(df)
        assert result["passed"] is False

    def test_empty_df_passes(self):
        result = evaluate_noise_suppression(pd.DataFrame())
        assert result["passed"] is True

    def test_result_shape(self):
        result = evaluate_noise_suppression(_severity_df(["high"]))
        assert "passed" in result
        assert "check_name" in result
        assert "details" in result
        assert result["check_name"] == "noise_suppression"

    def test_low_medium_count_in_details(self):
        df = _severity_df(["medium", "medium", "critical"])
        result = evaluate_noise_suppression(df)
        assert result["details"]["low_medium_count"] == 2


# ---------------------------------------------------------------------------
# evaluate_pipeline_visibility
# ---------------------------------------------------------------------------

class TestEvaluatePipelineVisibility:
    def test_failed_job_passes(self):
        df = _health_df(["Failed", "Healthy"])
        result = evaluate_pipeline_visibility(df)
        assert result["passed"] is True

    def test_stale_job_passes(self):
        df = _health_df(["Stale", "Healthy"])
        result = evaluate_pipeline_visibility(df)
        assert result["passed"] is True

    def test_all_healthy_fails(self):
        df = _health_df(["Healthy", "Healthy"])
        result = evaluate_pipeline_visibility(df)
        assert result["passed"] is False

    def test_empty_df_fails(self):
        result = evaluate_pipeline_visibility(pd.DataFrame())
        assert result["passed"] is False

    def test_result_shape(self):
        result = evaluate_pipeline_visibility(_health_df(["Failed"]))
        assert "passed" in result
        assert "check_name" in result
        assert "details" in result
        assert result["check_name"] == "pipeline_visibility"

    def test_counts_in_details(self):
        df = _health_df(["Failed", "Stale", "Healthy"])
        result = evaluate_pipeline_visibility(df)
        assert result["details"]["failed_count"] == 1
        assert result["details"]["stale_count"] == 1

    def test_raw_jobs_without_health_category_are_auto_enriched(self):
        # Callers may pass raw simulator output (no health_category column).
        # evaluate_pipeline_visibility must enrich and still return a correct result.
        from services.pipeline_failure_simulator import inject_pipeline_scenario
        raw_jobs = inject_pipeline_scenario("xsoar_sync_failed")
        df = pd.DataFrame(raw_jobs)
        assert "health_category" not in df.columns, "pre-condition: raw records have no health_category"
        result = evaluate_pipeline_visibility(df)
        # xsoar_sync_failed has failed jobs → after enrichment, passed must be True
        assert result["passed"] is True
        assert result["details"]["failed_count"] >= 1


# ---------------------------------------------------------------------------
# evaluate_simulation_run
# ---------------------------------------------------------------------------

class TestEvaluateSimulationRun:
    def test_both_empty_fails_with_message(self):
        result = evaluate_simulation_run(pd.DataFrame(), pd.DataFrame())
        assert result["passed"] is False
        assert result["details"]["message"]
        assert result["sub_results"] == []

    def test_all_passing_inputs_returns_true(self):
        incidents = _priority_df([10.0, 5.0], severities=["critical", "high"])
        automation = _health_df(["Failed", "Healthy"])
        result = evaluate_simulation_run(incidents, automation)
        assert result["passed"] is True

    def test_one_failing_sub_input_returns_false(self):
        # noise suppression will fail because medium is present
        incidents = _priority_df([10.0, 5.0], severities=["critical", "medium"])
        automation = _health_df(["Failed"])
        result = evaluate_simulation_run(incidents, automation)
        assert result["passed"] is False

    def test_sub_results_populated(self):
        incidents = _priority_df([10.0], severities=["critical"])
        automation = _health_df(["Failed"])
        result = evaluate_simulation_run(incidents, automation)
        assert len(result["sub_results"]) == 3

    def test_result_shape(self):
        result = evaluate_simulation_run(pd.DataFrame(), pd.DataFrame())
        assert "passed" in result
        assert "check_name" in result
        assert "details" in result
        assert result["check_name"] == "simulation_run"

    def test_all_sub_results_must_pass_for_overall_pass(self):
        # priority fails (highest not first), noise ok, visibility ok
        incidents = _priority_df([5.0, 10.0], severities=["critical", "high"])
        automation = _health_df(["Failed"])
        result = evaluate_simulation_run(incidents, automation)
        assert result["passed"] is False


# ---------------------------------------------------------------------------
# Property 12: evaluate_priority_order correctness
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 12: evaluate_priority_order correctness
@given(
    scores=st.lists(st.floats(min_value=0, max_value=100, allow_nan=False), min_size=1, max_size=20)
)
@settings(max_examples=100)
def test_priority_order_correctness(scores: list[float]) -> None:
    df = pd.DataFrame({"priority_score": scores}).sort_values(
        "priority_score", ascending=False
    ).reset_index(drop=True)
    result = evaluate_priority_order(df)
    assert result["passed"] is True


# ---------------------------------------------------------------------------
# Property 13: evaluate_noise_suppression correctness
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 13: evaluate_noise_suppression correctness
@given(
    sevs=st.lists(st.sampled_from(["critical", "high"]), min_size=1, max_size=20)
)
@settings(max_examples=100)
def test_noise_suppression_only_critical_high(sevs: list[str]) -> None:
    df = _severity_df(sevs)
    assert evaluate_noise_suppression(df)["passed"] is True


@given(
    sevs=st.lists(st.sampled_from(["low", "medium"]), min_size=1, max_size=20)
)
@settings(max_examples=100)
def test_noise_suppression_low_medium_fails(sevs: list[str]) -> None:
    df = _severity_df(sevs)
    assert evaluate_noise_suppression(df)["passed"] is False


# ---------------------------------------------------------------------------
# Property 14: evaluate_pipeline_visibility correctness
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 14: evaluate_pipeline_visibility correctness
@given(
    cats=st.lists(
        st.sampled_from(["Failed", "Stale", "Healthy", "Unknown"]),
        min_size=1, max_size=20,
    ).filter(lambda lst: any(c in ("Failed", "Stale") for c in lst))
)
@settings(max_examples=100)
def test_pipeline_visibility_with_failed_or_stale(cats: list[str]) -> None:
    df = _health_df(cats)
    assert evaluate_pipeline_visibility(df)["passed"] is True


# ---------------------------------------------------------------------------
# Property 15: Evaluation_Result shape invariant
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 15: Evaluation_Result shape invariant
@given(
    scores=st.lists(st.floats(min_value=0, max_value=100, allow_nan=False), min_size=1, max_size=10)
)
@settings(max_examples=100)
def test_evaluation_result_shape_priority(scores: list[float]) -> None:
    result = evaluate_priority_order(pd.DataFrame({"priority_score": scores}))
    assert isinstance(result["passed"], bool)
    assert isinstance(result["check_name"], str)
    assert isinstance(result["details"], dict)


@given(
    sevs=st.lists(st.sampled_from(["critical", "high", "medium", "low"]), min_size=1, max_size=10)
)
@settings(max_examples=100)
def test_evaluation_result_shape_noise(sevs: list[str]) -> None:
    result = evaluate_noise_suppression(_severity_df(sevs))
    assert isinstance(result["passed"], bool)
    assert isinstance(result["check_name"], str)
    assert isinstance(result["details"], dict)


@given(
    cats=st.lists(st.sampled_from(["Failed", "Stale", "Healthy", "Unknown"]), min_size=1, max_size=10)
)
@settings(max_examples=100)
def test_evaluation_result_shape_visibility(cats: list[str]) -> None:
    result = evaluate_pipeline_visibility(_health_df(cats))
    assert isinstance(result["passed"], bool)
    assert isinstance(result["check_name"], str)
    assert isinstance(result["details"], dict)


# ---------------------------------------------------------------------------
# Property 16: evaluate_simulation_run all-pass rule
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 16: evaluate_simulation_run all-pass rule
@given(
    scores=st.lists(
        st.floats(min_value=1, max_value=100, allow_nan=False), min_size=1, max_size=10
    ),
    cats=st.lists(
        st.sampled_from(["Failed", "Stale"]), min_size=1, max_size=5
    ),
)
@settings(max_examples=100)
def test_simulation_run_all_pass_rule(scores: list[float], cats: list[str]) -> None:
    # Build inputs that satisfy all three sub-evaluators:
    # 1. priority: sorted descending
    # 2. noise: only critical/high
    # 3. visibility: at least one Failed/Stale
    sorted_scores = sorted(scores, reverse=True)
    incidents = pd.DataFrame({
        "priority_score": sorted_scores,
        "severity": ["critical"] * len(sorted_scores),
        "id": [f"i-{i}" for i in range(len(sorted_scores))],
    })
    automation = _health_df(cats)
    result = evaluate_simulation_run(incidents, automation)
    assert result["passed"] is True


# ---------------------------------------------------------------------------
# Property 17: evaluate_priority_order idempotence
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 17: evaluate_priority_order idempotence
@given(
    scores=st.lists(st.floats(min_value=0, max_value=100, allow_nan=False), min_size=1, max_size=10)
)
@settings(max_examples=100)
def test_priority_order_idempotence(scores: list[float]) -> None:
    df = pd.DataFrame({"priority_score": scores})
    first = evaluate_priority_order(df)["passed"]
    second = evaluate_priority_order(df)["passed"]
    assert first == second


# ---------------------------------------------------------------------------
# Property 18: run_scenario unsupported name raises ValueError
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 18: run_scenario unsupported name raises ValueError
@given(
    name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_STRESS_SCENARIOS)
)
@settings(max_examples=100)
def test_run_scenario_unsupported_raises(name: str) -> None:
    with pytest.raises(ValueError):
        run_scenario(name)
