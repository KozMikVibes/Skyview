from __future__ import annotations

"""Stateless evaluation harness for the Simulated Incident and Stress-Test Framework.

All functions accept DataFrames as arguments and return result dicts.
Zero session state reads or writes anywhere in this module.
"""

from typing import Any

import pandas as pd

from services.automation_health_service import enrich_health, normalize_jobs
from services.incident_service import normalize_incidents
from services.incident_simulator import (
    SUPPORTED_INCIDENT_SCENARIOS,
    inject_incidents,
    inject_scenario,
)
from services.pipeline_failure_simulator import (
    SUPPORTED_PIPELINE_SCENARIOS,
    inject_pipeline_scenario,
)

# ---------------------------------------------------------------------------
# Stress-test scenario dispatch
# ---------------------------------------------------------------------------
# Each stress-test scenario maps to a specific combination of incident and
# pipeline simulator calls.  This table is the single source of truth for
# scenario wiring — the UI panel and run_scenario() both use it.
#
# Schema: (incident_keys, pipeline_keys, override_count)
#   incident_keys  — list of inject_scenario names to compose, or None
#   pipeline_keys  — list of inject_pipeline_scenario names to compose, or None
#   override_count — when set, calls inject_incidents(n) instead of inject_scenario
#
# scenario_b uses two pipeline scenarios (xsoar_sync_failed + threat_feed_upstream_error)
# to satisfy Req 7.1b: "XSOAR sync failed and threat feed stale".
#
# scenario_f composes smb_lateral_movement (older critical) + beaconing_detected
# (newer high) per the design's scenario mapping table (Req 7.5).

_STRESS_SCENARIO_DISPATCH: dict[
    str, tuple[list[str] | None, list[str] | None, int | None]
] = {
    # (incident_scenario_names, pipeline_scenario_names, override_count)
    "scenario_a_critical_normal": (
        ["petitpotam_dc_auth"],
        ["all_healthy"],
        None,
    ),
    "scenario_b_critical_pipeline_failure": (
        ["credential_dumping"],
        ["xsoar_sync_failed", "threat_feed_upstream_error"],
        None,
    ),
    "scenario_c_signal_overload": (
        None,
        ["all_healthy"],
        50,
    ),
    "scenario_d_false_positive_flood": (
        ["false_positive_flood"],
        ["all_healthy"],
        None,
    ),
    "scenario_e_visibility_compromised": (
        ["visibility_compromised"],
        ["mixed_degradation"],
        None,
    ),
    # scenario_f: compose smb_lateral_movement (older critical) +
    # beaconing_detected (newer high) per design scenario mapping table.
    "scenario_f_recency_conflict": (
        ["smb_lateral_movement", "beaconing_detected"],
        ["all_healthy"],
        None,
    ),
}

SUPPORTED_STRESS_SCENARIOS: list[str] = list(_STRESS_SCENARIO_DISPATCH.keys())


def _get_incidents_for_stress_scenario(
    incident_keys: list[str] | None,
    override_count: int | None,
) -> list[dict[str, Any]]:
    """Resolve the incident list for a stress-test scenario entry.

    When override_count is set, returns exactly that many generic incidents.
    When incident_keys is a list, composes records from all named scenarios.
    """
    if override_count is not None:
        return inject_incidents(override_count)
    if not incident_keys:
        return []
    records: list[dict[str, Any]] = []
    for key in incident_keys:
        records.extend(inject_scenario(key))
    return records


def _get_jobs_for_stress_scenario(
    pipeline_keys: list[str] | None,
) -> list[dict[str, Any]]:
    """Resolve the job list for a stress-test scenario entry.

    Composes records from all named pipeline scenarios.
    """
    if not pipeline_keys:
        return []
    records: list[dict[str, Any]] = []
    for key in pipeline_keys:
        records.extend(inject_pipeline_scenario(key))
    return records


def run_scenario(name: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run a named stress-test scenario and return (incidents, jobs).

    Uses the internal dispatch table to map stress-test scenario names to the
    correct simulator calls.  Raises ValueError for unrecognised names.
    """
    if name not in _STRESS_SCENARIO_DISPATCH:
        raise ValueError(
            f"Unsupported scenario: '{name}'. "
            f"Supported stress-test scenarios: {SUPPORTED_STRESS_SCENARIOS}"
        )
    incident_keys, pipeline_keys, override_count = _STRESS_SCENARIO_DISPATCH[name]
    incidents = _get_incidents_for_stress_scenario(incident_keys, override_count)
    jobs = _get_jobs_for_stress_scenario(pipeline_keys)
    return incidents, jobs


def evaluate_priority_order(items_df: pd.DataFrame) -> dict[str, Any]:
    """Verify the highest priority_score item appears at index 0.

    Returns: {"passed": bool, "check_name": "priority_order", "details": dict}
    """
    check = "priority_order"

    if items_df.empty:
        return {
            "passed": False,
            "check_name": check,
            "details": {"message": "Empty DataFrame — no items to evaluate."},
        }

    if "priority_score" not in items_df.columns:
        return {
            "passed": False,
            "check_name": check,
            "details": {"message": "Missing 'priority_score' column."},
        }

    scores = pd.to_numeric(items_df["priority_score"], errors="coerce")
    top_score = scores.iloc[0]
    max_score = scores.max()

    passed = bool(top_score == max_score)
    top_item_id = str(items_df.index[0])
    if "id" in items_df.columns:
        top_item_id = str(items_df["id"].iloc[0])
    elif "incident_id" in items_df.columns:
        top_item_id = str(items_df["incident_id"].iloc[0])

    return {
        "passed": passed,
        "check_name": check,
        "details": {
            "top_item_id": top_item_id,
            "top_score": float(top_score) if pd.notna(top_score) else None,
            "max_score": float(max_score) if pd.notna(max_score) else None,
            "message": (
                "Top item has the highest priority score."
                if passed
                else f"Top item score {top_score} is not the maximum ({max_score})."
            ),
        },
    }


def evaluate_noise_suppression(items_df: pd.DataFrame) -> dict[str, Any]:
    """Verify no low/medium severity items remain after suppression.

    Returns: {"passed": bool, "check_name": "noise_suppression", "details": dict}
    """
    check = "noise_suppression"

    if items_df.empty or "severity" not in items_df.columns:
        low_medium_count = 0
    else:
        severities = items_df["severity"].astype(str).str.lower()
        low_medium_count = int(severities.isin({"low", "medium"}).sum())

    passed = low_medium_count == 0
    return {
        "passed": passed,
        "check_name": check,
        "details": {
            "low_medium_count": low_medium_count,
            "message": (
                "No low/medium severity items present."
                if passed
                else f"{low_medium_count} low/medium severity item(s) found."
            ),
        },
    }


def evaluate_pipeline_visibility(automation_df: pd.DataFrame) -> dict[str, Any]:
    """Verify at least one Failed or Stale job is visible.

    Accepts either a raw jobs DataFrame (HEALTH_COLUMNS only) or an already-
    enriched DataFrame (with health_category).  When health_category is absent
    the DataFrame is enriched in-place via enrich_health() so that callers
    passing raw simulator output get correct results without a separate step.

    Returns: {"passed": bool, "check_name": "pipeline_visibility", "details": dict}
    """
    check = "pipeline_visibility"

    if automation_df.empty:
        return {
            "passed": False,
            "check_name": check,
            "details": {
                "failed_count": 0,
                "stale_count": 0,
                "message": "No automation data or missing 'health_category' column.",
            },
        }

    # Auto-enrich when the caller passes raw simulator output.
    if "health_category" not in automation_df.columns:
        automation_df = enrich_health(normalize_jobs(automation_df.to_dict("records")))

    cats = automation_df["health_category"].astype(str)
    failed_count = int((cats == "Failed").sum())
    stale_count = int((cats == "Stale").sum())
    passed = (failed_count + stale_count) > 0

    return {
        "passed": passed,
        "check_name": check,
        "details": {
            "failed_count": failed_count,
            "stale_count": stale_count,
            "message": (
                f"{failed_count} failed, {stale_count} stale job(s) visible."
                if passed
                else "No failed or stale jobs detected — pipeline appears healthy."
            ),
        },
    }


def evaluate_simulation_run(
    incidents_df: pd.DataFrame,
    automation_df: pd.DataFrame,
) -> dict[str, Any]:
    """Run all three evaluators and return a combined result.

    passed=True iff ALL three sub-evaluators pass.
    Returns empty-input result when both DataFrames are empty.
    """
    check = "simulation_run"

    if incidents_df.empty and automation_df.empty:
        return {
            "passed": False,
            "check_name": check,
            "details": {"message": "Empty input — no incidents or jobs to evaluate."},
            "sub_results": [],
        }

    sub_results = [
        evaluate_priority_order(incidents_df),
        evaluate_noise_suppression(incidents_df),
        evaluate_pipeline_visibility(automation_df),
    ]

    all_passed = all(r["passed"] for r in sub_results)
    failed_checks = [r["check_name"] for r in sub_results if not r["passed"]]

    return {
        "passed": all_passed,
        "check_name": check,
        "details": {
            "message": (
                "All checks passed."
                if all_passed
                else f"Failed checks: {failed_checks}"
            ),
        },
        "sub_results": sub_results,
    }
