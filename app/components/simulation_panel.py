from __future__ import annotations

"""Simulation control panel and banner for the Stress-Test Framework.

Rendered only when debug mode or command mode is active.
All session state keys are namespaced to avoid collisions with live data keys.
"""

import logging

import streamlit as st

from app.utils.debug import is_debug_mode
from services.stress_test_service import SUPPORTED_STRESS_SCENARIOS

logger = logging.getLogger(__name__)

_SCENARIOS = SUPPORTED_STRESS_SCENARIOS

_DEFAULTS: dict = {
    "simulation_mode": False,
    "simulation_scenario": "scenario_a_critical_normal",
    "simulation_incident_count": 5,
    "simulation_pipeline_failures": False,
    "simulation_action_log": [],
}


def render_simulation_panel() -> None:
    """Render simulation controls in the sidebar.

    Only visible when debug mode or command mode is active.
    Manages session state keys:
      simulation_mode, simulation_scenario, simulation_incident_count,
      simulation_pipeline_failures, simulation_action_log
    """
    if not (is_debug_mode() or st.session_state.get("command_mode", False)):
        return

    try:
        for key, default in _DEFAULTS.items():
            st.session_state.setdefault(key, default)

        with st.sidebar.expander("🧪 Simulation Controls", expanded=False):
            st.session_state["simulation_mode"] = st.toggle(
                "Enable Simulation Mode",
                value=st.session_state["simulation_mode"],
                key="_sim_mode_toggle",
            )
            st.session_state["simulation_scenario"] = st.selectbox(
                "Active Scenario",
                options=_SCENARIOS,
                index=_SCENARIOS.index(st.session_state["simulation_scenario"])
                if st.session_state["simulation_scenario"] in _SCENARIOS
                else 0,
                key="_sim_scenario_select",
            )
            st.session_state["simulation_incident_count"] = st.number_input(
                "Incident Count",
                min_value=1,
                max_value=100,
                value=st.session_state["simulation_incident_count"],
                step=1,
                key="_sim_incident_count",
            )
            st.session_state["simulation_pipeline_failures"] = st.toggle(
                "Inject Pipeline Failures",
                value=st.session_state["simulation_pipeline_failures"],
                key="_sim_pipeline_failures_toggle",
            )
            if st.button("Reset Simulation", key="_sim_reset_btn"):
                for key in _DEFAULTS:
                    st.session_state.pop(key, None)
                st.rerun()

    except Exception:
        logger.error("Simulation panel failed to render", exc_info=True)
        st.sidebar.error("Simulation panel unavailable.")


def render_simulation_banner() -> None:
    """Render a blue info banner when simulation mode is active.

    No-op when simulation_mode is False or absent.
    Uses st.info (blue) — visually distinct from red/yellow/green trust banners.
    The message explicitly states data is synthetic so operators cannot confuse
    simulated output with live operational data (Req 4.1, 4.2, 4.3).
    """
    if not st.session_state.get("simulation_mode", False):
        return
    scenario = st.session_state.get("simulation_scenario", "—")
    count = st.session_state.get("simulation_incident_count", "—")
    st.info(
        f"🔵 SIMULATION MODE ACTIVE — Data shown is synthetic and NOT from live sources. "
        f"Scenario: {scenario} | Incidents: {count}"
    )
