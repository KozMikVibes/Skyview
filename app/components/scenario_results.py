from __future__ import annotations

"""Scenario run summary display for the Stress-Test Framework.

Renders the Evaluation_Result dict produced by stress_test_service.
Never displays live data records or real incident identifiers.
"""

import streamlit as st


def render_scenario_results(eval_result: dict | None) -> None:
    """Render the scenario run summary.

    Shows: overall PASS/FAIL, scenario name, incident count, failed/stale job
    counts, top-ranked item, and per-check pass/fail status.
    Renders an explicit empty state when eval_result is None or empty.
    """
    if not eval_result:
        st.info("No simulation run active.")
        return

    passed = eval_result.get("passed", False)
    details = eval_result.get("details", {})
    sub_results = eval_result.get("sub_results", [])

    # Overall status
    if passed:
        st.success("✅ PASS — All checks passed.")
    else:
        st.error("❌ FAIL — One or more checks failed.")

    # Summary metrics row
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Scenario", details.get("scenario_name", "—"))
    col2.metric("Incidents", details.get("incident_count", "—"))
    col3.metric("Failed Jobs", details.get("failed_job_count", "—"))
    col4.metric("Stale Jobs", details.get("stale_job_count", "—"))
    col5.metric("Top Item", details.get("top_item_id", "—"))

    # Per-check results
    if sub_results:
        st.divider()
        st.caption("Check results")
        for check in sub_results:
            icon = "✅" if check.get("passed") else "❌"
            name = check.get("check_name", "unknown")
            msg = check.get("details", {}).get("message", "")
            st.write(f"{icon} **{name}** — {msg}")
