# Requirements Document

## Introduction

The Simulated Incident and Stress-Test Framework adds a controlled synthetic testing layer to Skyview. It enables operators and engineers to validate Command Mode behavior, priority scoring logic, noise suppression, and pipeline trust signals under realistic incident conditions without touching live data or external integrations. The framework supports repeatable scenario-driven injection of synthetic incidents and automation failures, an in-dashboard simulation control panel, an evaluation harness for scoring validation, and a scenario results view. All simulation logic is strictly isolated from live data paths.

## Glossary

- **Dashboard**: The Skyview Streamlit application.
- **Simulation_Mode**: The toggleable state stored in `st.session_state["simulation_mode"]` that activates synthetic data overlays.
- **Simulation_Panel**: The UI component (`app/components/simulation_panel.py`) that controls simulation settings, visible only in Debug Mode or Command Mode.
- **Incident_Simulator**: The service (`services/incident_simulator.py`) responsible for generating synthetic incident records.
- **Pipeline_Failure_Simulator**: The service (`services/pipeline_failure_simulator.py`) responsible for generating synthetic automation health records.
- **Stress_Test_Service**: The service (`services/stress_test_service.py`) that evaluates priority ordering, noise suppression, and pipeline visibility for a simulation run.
- **Scenario**: A named, predefined configuration of synthetic incidents and/or pipeline failures used to exercise a specific Dashboard behavior.
- **Simulated_Incident**: A synthetic incident record produced by the Incident_Simulator that conforms to the Incidents data contract.
- **Simulated_Job**: A synthetic automation health record produced by the Pipeline_Failure_Simulator that conforms to the Automation Health data contract.
- **Evaluation_Result**: A machine-readable dictionary produced by the Stress_Test_Service summarizing validation outcomes for a simulation run.
- **Scenario_Results_View**: The UI component (`app/components/scenario_results.py`) that displays the Evaluation_Result for the current simulation run.
- **Mock_Action_Log**: The append-only record of operator actions taken against simulated incident IDs during Simulation_Mode, stored in `st.session_state["simulation_action_log"]`.
- **Command_Mode**: The toggleable operational state defined in the SOC Command Mode spec, stored in `st.session_state["command_mode"]`.
- **Priority_Panel**: The component that ranks and surfaces the top actionable items during Command_Mode, as defined in the SOC Command Mode spec.
- **Alert_Stream**: The time-ordered feed of recent high-priority events displayed during Command_Mode, as defined in the SOC Command Mode spec.
- **Action_Panel**: The component providing mock operator response actions during Command_Mode, as defined in the SOC Command Mode spec.
- **Freshness_Banner**: The system-wide trust and freshness banner rendered by `app/components/freshness_banner.py`.
- **Noise_Suppression**: The filtering behavior that hides low-severity and low-confidence data, as defined in the SOC Command Mode spec.
- **Live_Data**: Data sourced from real integrations (OpenCTI, XSOAR) or mock data representing real system state.
- **Operator**: A SOC analyst or engineer using the Dashboard.

---

## Requirements

### Requirement 1: Incident Simulation Service

**User Story:** As an Operator, I want to generate synthetic incident records on demand, so that I can exercise Dashboard logic without depending on live integration data.

#### Acceptance Criteria

1. THE Incident_Simulator SHALL expose a `generate_simulated_incident()` function that returns a single synthetic incident dictionary.
2. THE Incident_Simulator SHALL expose an `inject_incidents(n: int = 5)` function that returns a list of `n` synthetic incident dictionaries.
3. THE Incident_Simulator SHALL expose an `inject_scenario(name: str)` function that returns a list of synthetic incident dictionaries matching the named Scenario.
4. WHEN `inject_scenario` is called with a supported scenario name, THE Incident_Simulator SHALL return records specific to that scenario's defined payload.
5. THE Incident_Simulator SHALL support the following scenario names: `petitpotam_dc_auth`, `credential_dumping`, `beaconing_detected`, `smb_lateral_movement`, `false_positive_flood`, `visibility_compromised`.
6. IF `inject_scenario` is called with an unsupported scenario name, THEN THE Incident_Simulator SHALL raise a `ValueError` with a descriptive message identifying the unsupported name.
7. EACH Simulated_Incident returned by the Incident_Simulator SHALL include all of the following fields: `incident_id`, `timestamp`, `source_system`, `event_type`, `severity`, `mitre_technique`, `confidence`, `summary`, `related_job_failure`, `observed_last_minutes`, `recommended_action_seed`.
8. EACH Simulated_Incident SHALL include an `actor_or_campaign` field, which MAY be null when no actor or campaign is applicable to the scenario.
9. THE Incident_Simulator SHALL produce records whose field names and types are compatible with the normalized Incidents data contract used by `services/incident_service.py`.
10. THE Incident_Simulator SHALL NOT make any calls to external systems (OpenCTI, XSOAR) or read from live data sources.
11. WHEN `inject_incidents(n)` is called with a positive integer `n`, THE Incident_Simulator SHALL return a list of exactly `n` records (count invariant).

---

### Requirement 2: Automation Failure Simulation Service

**User Story:** As an Operator, I want to generate synthetic pipeline failure records on demand, so that I can test how the Dashboard surfaces trust degradation without affecting live automation health data.

#### Acceptance Criteria

1. THE Pipeline_Failure_Simulator SHALL expose a `simulate_pipeline_failures()` function that returns a list of synthetic automation health dictionaries.
2. THE Pipeline_Failure_Simulator SHALL expose an `inject_pipeline_scenario(name: str)` function that returns a list of synthetic automation health dictionaries matching the named Scenario.
3. WHEN `inject_pipeline_scenario` is called with a supported scenario name, THE Pipeline_Failure_Simulator SHALL return records specific to that scenario's defined state.
4. THE Pipeline_Failure_Simulator SHALL support the following scenario names: `xsoar_sync_failed`, `opencti_stale`, `threat_feed_upstream_error`, `dashboard_cache_stale`, `mixed_degradation`, `all_healthy`.
5. IF `inject_pipeline_scenario` is called with an unsupported scenario name, THEN THE Pipeline_Failure_Simulator SHALL raise a `ValueError` with a descriptive message identifying the unsupported name.
6. EACH Simulated_Job returned by the Pipeline_Failure_Simulator SHALL include all fields required by the Automation Health data contract: `job_name`, `source_system`, `status`, `last_run`, `last_success`, `duration_seconds`, `records_processed`, `errors`, `freshness_threshold_minutes`.
7. THE Pipeline_Failure_Simulator SHALL produce records that can be passed directly to `services/automation_health_service.normalize_jobs()` without schema errors (contract compatibility invariant).
8. THE Pipeline_Failure_Simulator SHALL NOT make any calls to external systems or read from live data sources.
9. WHEN the `all_healthy` scenario is injected, THE Pipeline_Failure_Simulator SHALL return records where every Simulated_Job has `status` equal to `"success"` and `errors` equal to null.
10. WHEN the `xsoar_sync_failed` scenario is injected, THE Pipeline_Failure_Simulator SHALL return at least one Simulated_Job with `source_system` equal to `"XSOAR"` and `status` equal to `"failed"`.

---

### Requirement 3: Simulation Control Panel

**User Story:** As an Operator, I want a control panel to enable simulation mode, select a scenario, and configure injection parameters, so that I can run repeatable stress tests from within the Dashboard.

#### Acceptance Criteria

1. THE Simulation_Panel SHALL only be rendered when Debug Mode is active (`is_debug_mode()` returns `True`) or Command_Mode is active (`st.session_state["command_mode"]` is `True`).
2. WHILE the Simulation_Panel is not visible, THE Dashboard SHALL render all pages identically to their behavior without the Simulation_Panel present.
3. THE Simulation_Panel SHALL provide a toggle to enable or disable Simulation_Mode, persisted in `st.session_state["simulation_mode"]`.
4. THE Simulation_Panel SHALL provide a selector for the active Scenario, persisted in `st.session_state["simulation_scenario"]`.
5. THE Simulation_Panel SHALL provide a numeric input for incident count, persisted in `st.session_state["simulation_incident_count"]`.
6. THE Simulation_Panel SHALL provide a toggle to enable or disable pipeline failure injection, persisted in `st.session_state["simulation_pipeline_failures"]`.
7. THE Simulation_Panel SHALL provide a reset control that clears all four simulation session state keys to their default values.
8. WHEN Simulation_Mode is enabled, THE Dashboard SHALL use simulated data as an additive overlay or scoped override within page and service load paths.
9. WHEN Simulation_Mode is enabled, THE Dashboard SHALL NOT mutate any Live_Data records or session state keys belonging to non-simulation components.
10. WHEN Simulation_Mode is disabled after having been enabled, THE Dashboard SHALL produce page output equivalent to a session where Simulation_Mode was never enabled (round-trip property).
11. IF the Simulation_Panel fails to render, THEN THE Dashboard SHALL fall back to standard page rendering rather than raising an unhandled exception.

---

### Requirement 4: Simulation Mode Banner

**User Story:** As an Operator, I want a clearly visible banner when simulation mode is active, so that I never confuse simulated data with real operational data.

#### Acceptance Criteria

1. WHILE Simulation_Mode is active, THE Dashboard SHALL display a "SIMULATION MODE ACTIVE" banner at the top of every page before any page-specific content.
2. THE Simulation_Mode banner SHALL use a blue or purple color scheme to visually distinguish it from the red/yellow/green trust signal banners used by the Freshness_Banner and Command_Mode banner.
3. WHILE Simulation_Mode is active, THE Dashboard SHALL display the active Scenario name and the configured incident count within the banner.
4. WHILE Simulation_Mode is disabled, THE Dashboard SHALL NOT display the Simulation_Mode banner on any page.
5. THE Simulation_Mode banner SHALL NOT replace or suppress the Freshness_Banner or the Command_Mode banner — all applicable banners SHALL be displayed simultaneously when their respective modes are active.

---

### Requirement 5: Command Mode Integration

**User Story:** As an Operator, I want Command Mode to consume simulated data when simulation mode is active, so that I can validate the full Command Mode pipeline under controlled conditions.

#### Acceptance Criteria

1. WHEN Command_Mode is active and Simulation_Mode is enabled, THE Priority_Panel SHALL consume Simulated_Incidents in place of or in addition to Live_Data incidents.
2. WHEN Command_Mode is active and Simulation_Mode is enabled, THE Alert_Stream SHALL consume Simulated_Incidents in place of or in addition to Live_Data incidents.
3. WHEN Command_Mode is active, Simulation_Mode is enabled, and pipeline failure injection is enabled, THE Freshness_Banner SHALL reflect the health state derived from Simulated_Jobs rather than Live_Data jobs.
4. WHEN Command_Mode is active and Simulation_Mode is enabled, THE Action_Panel SHALL remain functional and SHALL log actions against Simulated_Incident IDs in the Mock_Action_Log.
5. WHILE Command_Mode is active and Simulation_Mode is disabled, THE Dashboard SHALL behave identically to Command_Mode without the simulation framework present (non-breaking constraint).
6. WHILE Command_Mode is disabled and Simulation_Mode is enabled, THE Dashboard SHALL apply simulated data overlays to standard page views without activating Command_Mode behaviors.

---

### Requirement 6: Mock Action Logging During Simulation

**User Story:** As an Operator, I want actions taken against simulated incidents to be logged and clearly marked as simulated, so that mock actions are never confused with real operational decisions.

#### Acceptance Criteria

1. WHEN an operator action is invoked against a Simulated_Incident ID during Simulation_Mode, THE Mock_Action_Log SHALL record the action type, timestamp (UTC), and the Simulated_Incident ID.
2. EACH entry in the Mock_Action_Log SHALL include a `simulated` field set to `True`.
3. THE Mock_Action_Log SHALL NOT trigger any calls to external systems (XSOAR, OpenCTI) regardless of the action type invoked.
4. WHEN N distinct actions are invoked against simulated incidents in sequence, THE Mock_Action_Log SHALL contain exactly N entries (append invariant).
5. WHILE Simulation_Mode is active, THE Dashboard SHALL display Mock_Action_Log entries separately from any real Operator_Log entries, with a clear visual label indicating they are simulated.
6. WHEN the Simulation_Panel reset control is activated, THE Mock_Action_Log SHALL be cleared rather than accumulating entries across simulation runs.

---

### Requirement 7: Stress-Test Scenarios

**User Story:** As an Operator, I want six predefined stress-test scenarios that exercise specific Dashboard behaviors, so that I can validate the system against known edge cases in a repeatable way.

#### Acceptance Criteria

1. THE Incident_Simulator and Pipeline_Failure_Simulator SHALL together support the following six named stress-test scenarios:
   - `scenario_a_critical_normal`: one critical-severity Simulated_Incident, all Simulated_Jobs healthy.
   - `scenario_b_critical_pipeline_failure`: one critical-severity Simulated_Incident, XSOAR sync failed and threat feed stale.
   - `scenario_c_signal_overload`: fifty mixed-severity Simulated_Incidents, all pipelines healthy.
   - `scenario_d_false_positive_flood`: many medium-severity Simulated_Incidents plus exactly one critical-severity Simulated_Incident.
   - `scenario_e_visibility_compromised`: no major incidents, multiple failed and stale Simulated_Jobs.
   - `scenario_f_recency_conflict`: one older critical-severity Simulated_Incident and one newer high-severity Simulated_Incident.
2. WHEN `scenario_c_signal_overload` is injected, THE Incident_Simulator SHALL return exactly 50 Simulated_Incidents.
3. WHEN `scenario_d_false_positive_flood` is injected, THE Incident_Simulator SHALL return at least one Simulated_Incident with `severity` equal to `"critical"` and at least ten Simulated_Incidents with `severity` equal to `"medium"`.
4. WHEN `scenario_e_visibility_compromised` is injected, THE Pipeline_Failure_Simulator SHALL return at least one Simulated_Job with `status` equal to `"failed"` and at least one Simulated_Job with a stale `last_run` timestamp exceeding its `freshness_threshold_minutes`.
5. WHEN `scenario_f_recency_conflict` is injected, THE Incident_Simulator SHALL return exactly two Simulated_Incidents where the critical-severity record has an older `timestamp` than the high-severity record.
6. FOR ALL stress-test scenarios, THE Incident_Simulator and Pipeline_Failure_Simulator SHALL return the same records when the same scenario name is called multiple times with no intervening state changes (repeatability property).
7. THE Stress_Test_Service SHALL expose a `run_scenario(name: str)` function that calls both `inject_scenario(name)` on the Incident_Simulator and `inject_pipeline_scenario(name)` on the Pipeline_Failure_Simulator using the same scenario name, and returns a tuple of (incidents: list[dict], jobs: list[dict]).
8. WHEN `run_scenario` is called with a scenario name that is valid for the Incident_Simulator but has no matching pipeline scenario, THE Stress_Test_Service SHALL return the incident records paired with an empty jobs list rather than raising an exception.
9. WHEN `run_scenario` is called with an unsupported scenario name for both simulators, THE Stress_Test_Service SHALL raise a `ValueError` with a descriptive message.

---

### Requirement 8: Evaluation Harness

**User Story:** As an Operator, I want an evaluation harness that validates priority ordering, noise suppression, and pipeline visibility for a simulation run, so that I can confirm the Dashboard is behaving correctly under each scenario.

#### Acceptance Criteria

1. THE Stress_Test_Service SHALL expose an `evaluate_priority_order(items_df)` function that accepts a DataFrame of scored items and returns an Evaluation_Result dictionary.
2. THE Stress_Test_Service SHALL expose an `evaluate_noise_suppression(items_df)` function that accepts a DataFrame of items and returns an Evaluation_Result dictionary.
3. THE Stress_Test_Service SHALL expose an `evaluate_pipeline_visibility(automation_df)` function that accepts a DataFrame of automation health records and returns an Evaluation_Result dictionary.
4. THE Stress_Test_Service SHALL expose an `evaluate_simulation_run(incidents_df, automation_df)` function that calls the three sub-evaluators and returns a combined Evaluation_Result dictionary.
5. WHEN `evaluate_priority_order` is called with a non-empty DataFrame containing a `priority_score` column, THE Stress_Test_Service SHALL verify that the item with the highest `priority_score` appears first in the ranked output and SHALL set `passed` to `True` if and only if that condition holds.
6. WHEN `evaluate_noise_suppression` is called with a DataFrame after Noise_Suppression has been applied, THE Stress_Test_Service SHALL verify that no items with `severity` equal to `"low"` or `"medium"` are present and SHALL set `passed` accordingly.
7. WHEN `evaluate_pipeline_visibility` is called with a DataFrame containing at least one job with `health_category` equal to `"Failed"` or `"Stale"`, THE Stress_Test_Service SHALL set `passed` to `True`.
8. EACH Evaluation_Result dictionary returned by the Stress_Test_Service SHALL include at minimum: `passed` (bool), `check_name` (str), and `details` (dict).
9. WHEN `evaluate_simulation_run` is called with empty DataFrames, THE Stress_Test_Service SHALL return an Evaluation_Result with `passed` equal to `False` and a descriptive message in `details` rather than raising an exception.
10. WHEN `evaluate_simulation_run` is called with non-empty DataFrames, THE combined Evaluation_Result `passed` field SHALL be `True` if and only if ALL three sub-evaluator results have `passed` equal to `True` (all-pass rule).
11. FOR ALL valid non-empty inputs, applying `evaluate_priority_order` twice to the same DataFrame SHALL return the same `passed` result (idempotence property).
12. THE Stress_Test_Service SHALL operate exclusively on DataFrames passed as arguments and SHALL NOT read from or write to any session state, cache, or external system.

---

### Requirement 9: Scenario Results View

**User Story:** As an Operator, I want a summary view of the current simulation run's evaluation results, so that I can quickly confirm whether the Dashboard passed or failed each validation check.

#### Acceptance Criteria

1. THE Scenario_Results_View SHALL display the following fields for the current simulation run: scenario name, incident count, failed job count, stale job count, top-ranked item identifier, and a per-check pass/fail status for each Evaluation_Result.
2. WHEN all Evaluation_Result checks have `passed` equal to `True`, THE Scenario_Results_View SHALL display an overall "PASS" status.
3. WHEN any Evaluation_Result check has `passed` equal to `False`, THE Scenario_Results_View SHALL display an overall "FAIL" status and SHALL identify which specific checks failed.
4. WHILE Simulation_Mode is disabled, THE Scenario_Results_View SHALL display an explicit empty state message rather than stale results from a previous run.
5. THE Scenario_Results_View SHALL render without raising an exception when called with an empty or null Evaluation_Result.
6. THE Scenario_Results_View SHALL NOT display any Live_Data records or real incident identifiers — only simulated run metadata and evaluation outcomes.

---

### Requirement 10: Data Isolation

**User Story:** As a Dashboard maintainer, I want simulation logic to be strictly isolated from live data paths, so that enabling simulation mode can never corrupt or mutate real operational data.

#### Acceptance Criteria

1. THE Incident_Simulator and Pipeline_Failure_Simulator SHALL be implemented as standalone service modules with no imports from live integration clients (`integrations/opencti_client.py`, `integrations/xsoar_client.py`).
2. WHEN Simulation_Mode is enabled, THE Dashboard SHALL NOT overwrite any session state keys used by non-simulation components with simulated values.
3. THE Simulation_Panel SHALL apply simulated data as an additive overlay or a scoped override within the page render path, not as a mutation of shared service caches.
4. WHEN Simulation_Mode is disabled, THE Dashboard SHALL produce output from Live_Data sources that is equivalent to output produced in a session where Simulation_Mode was never enabled (isolation invariant).
5. THE Mock_Action_Log SHALL be stored under `st.session_state["simulation_action_log"]`, a key distinct from the real Operator_Log key.
6. THE Stress_Test_Service SHALL NOT read from or write to any session state, cache, or external system — it SHALL operate exclusively on DataFrames passed as function arguments.

---

### Requirement 11: Test Coverage

**User Story:** As a developer, I want automated tests for all simulation services, so that regressions in scenario logic or evaluation correctness are caught before deployment.

#### Acceptance Criteria

1. THE test suite SHALL include `tests/test_incident_simulator.py` covering: each supported scenario returns the expected record count, each generated Simulated_Incident includes all required fields, and an unsupported scenario name raises a `ValueError`.
2. THE test suite SHALL include `tests/test_pipeline_failure_simulator.py` covering: each supported pipeline scenario returns records with the expected health states, each Simulated_Job includes all Automation Health contract fields, and an unsupported scenario name raises a `ValueError`.
3. THE test suite SHALL include `tests/test_stress_test_service.py` covering: critical-severity items rank above medium-severity items in `evaluate_priority_order` output for the false-positive flood scenario, `evaluate_pipeline_visibility` returns `passed` equal to `True` when failed or stale jobs are present, and `evaluate_simulation_run` returns `passed` equal to `False` for empty inputs.
4. WHEN the false-positive flood scenario is evaluated by `evaluate_priority_order`, THE Stress_Test_Service SHALL rank the single critical-severity item above all medium-severity items (critical-over-medium invariant).
5. ALL simulation service tests SHALL pass without requiring any live integration credentials or network access.
6. THE test suite SHALL verify that `inject_incidents(n)` returns exactly `n` records for at least three representative values of `n` (count invariant).
