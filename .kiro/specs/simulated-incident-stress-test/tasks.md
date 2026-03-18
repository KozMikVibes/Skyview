# Implementation Plan: Simulated Incident and Stress-Test Framework

## Overview

Implement the simulation framework as three service modules, two UI components, and inline banner integration. Services are pure data factories with no integration imports. The evaluation harness is stateless. UI components gate on `is_debug_mode()` or `command_mode`. All tests run without network access or credentials.

## Tasks

- [x] 1. Implement `services/incident_simulator.py`
  - Define `REQUIRED_SIM_FIELDS` and `SUPPORTED_INCIDENT_SCENARIOS` constants
  - Implement `generate_simulated_incident() -> dict` returning all required simulation fields plus INCIDENT_COLUMNS-compatible fields (`id`, `name`, `severity`, `status`, `sourceBrand`, `owner`, `created`, `closed`, `mttd_minutes`, `mttr_minutes`, `mitre_techniques`, `alert_source`)
  - Implement `inject_incidents(n: int = 5) -> list[dict]` — raises `ValueError` if `n < 1`, returns exactly `n` records
  - Implement `inject_scenario(name: str) -> list[dict]` with an internal dispatch table for the six supported names: `petitpotam_dc_auth`, `credential_dumping`, `beaconing_detected`, `smb_lateral_movement`, `false_positive_flood`, `visibility_compromised`
  - Each scenario function returns a fixed, deterministic list of records (no randomness — ensures repeatability property)
  - `false_positive_flood` returns exactly 1 critical + ≥10 medium records; `visibility_compromised` returns no critical/high records; `smb_lateral_movement` returns 1 older critical; `beaconing_detected` returns 1 newer high
  - Raise `ValueError("Unsupported scenario: '{name}'. Supported scenarios: {list}")` for unknown names
  - No imports from `integrations/opencti_client.py` or `integrations/xsoar_client.py`
  - Use `from __future__ import annotations`, type hints, and docstrings following `services/incident_service.py` style
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 7.1, 10.1_

- [x] 2. Write unit tests for `services/incident_simulator.py` in `tests/test_incident_simulator.py`
  - [x] 2.1 Write unit tests covering all six scenario names, field presence, count invariants, and ValueError on unsupported name
    - Test each of the six `inject_scenario` names returns records with expected severity distribution and field values
    - Test `inject_scenario("petitpotam_dc_auth")` returns records with `mitre_technique` referencing NTLM/Kerberos (e.g. `T1557.001`, `T1558`)
    - Test `inject_scenario("false_positive_flood")` returns ≥10 medium-severity records and exactly 1 critical-severity record
    - Test `inject_scenario("visibility_compromised")` returns no critical or high severity records
    - Test `inject_scenario` with an unsupported name raises `ValueError`
    - Test `inject_incidents(1)`, `inject_incidents(5)`, `inject_incidents(50)` return exactly n records
    - Test all required simulation fields are present on each returned record
    - Follow `tests/test_automation_health_service.py` style: `from __future__ import annotations`, helper functions, grouped sections
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.11, 11.1, 11.6_

  - [ ]* 2.2 Write property test: Property 1 — inject_incidents count invariant
    - `# Feature: simulated-incident-stress-test, Property 1: inject_incidents count invariant`
    - `@given(n=st.integers(min_value=1, max_value=100))` with `@settings(max_examples=100)`
    - Assert `len(inject_incidents(n)) == n`
    - _Requirements: 1.2, 1.11_

  - [ ]* 2.3 Write property test: Property 2 — simulated incident field completeness
    - `# Feature: simulated-incident-stress-test, Property 2: simulated incident field completeness`
    - `@given(n=st.integers(min_value=1, max_value=20))` with `@settings(max_examples=100)`
    - Assert every record from `inject_incidents(n)` contains all `REQUIRED_SIM_FIELDS`
    - _Requirements: 1.7, 1.8_

  - [ ]* 2.4 Write property test: Property 3 — simulated incident contract compatibility
    - `# Feature: simulated-incident-stress-test, Property 3: simulated incident contract compatibility`
    - `@given(n=st.integers(min_value=1, max_value=20))` with `@settings(max_examples=100)`
    - Call `normalize_incidents(inject_incidents(n))` and assert all `INCIDENT_COLUMNS` are present in the result
    - _Requirements: 1.9_

  - [ ]* 2.5 Write property test: Property 4 — unsupported incident scenario raises ValueError
    - `# Feature: simulated-incident-stress-test, Property 4: unsupported incident scenario raises ValueError`
    - `@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_INCIDENT_SCENARIOS))` with `@settings(max_examples=100)`
    - Assert `inject_scenario(name)` raises `ValueError`
    - _Requirements: 1.6_

- [x] 3. Implement `services/pipeline_failure_simulator.py`
  - Define `SUPPORTED_PIPELINE_SCENARIOS` constant
  - Implement `simulate_pipeline_failures() -> list[dict]` returning a default set of synthetic job health dicts
  - Implement `inject_pipeline_scenario(name: str) -> list[dict]` with dispatch for: `xsoar_sync_failed`, `opencti_stale`, `threat_feed_upstream_error`, `dashboard_cache_stale`, `mixed_degradation`, `all_healthy`
  - Each record must include all HEALTH_COLUMNS fields: `job_name`, `source_system`, `status`, `last_run`, `last_success`, `duration_seconds`, `records_processed`, `errors`, `freshness_threshold_minutes`
  - `all_healthy`: every record has `status="success"` and `errors=None`
  - `xsoar_sync_failed`: at least one record with `source_system="XSOAR"` and `status="failed"`
  - `mixed_degradation`: at least one failed record and at least one record with a stale `last_run` (older than its `freshness_threshold_minutes`)
  - All scenarios are deterministic (no randomness)
  - Raise `ValueError("Unsupported scenario: '{name}'. Supported scenarios: {list}")` for unknown names
  - No imports from `integrations/opencti_client.py` or `integrations/xsoar_client.py`
  - Use `from __future__ import annotations`, type hints, and docstrings
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 10.1_

- [x] 4. Write unit tests for `services/pipeline_failure_simulator.py` in `tests/test_pipeline_failure_simulator.py`
  - [x] 4.1 Write unit tests covering all six pipeline scenario names, field presence, health states, and ValueError on unsupported name
    - Test each of the six `inject_pipeline_scenario` names returns records with expected health states
    - Test `inject_pipeline_scenario("all_healthy")` returns only `status="success"` records with null errors
    - Test `inject_pipeline_scenario("xsoar_sync_failed")` returns at least one record with `source_system="XSOAR"` and `status="failed"`
    - Test `inject_pipeline_scenario("mixed_degradation")` returns at least one failed and one stale record
    - Test `inject_pipeline_scenario` with an unsupported name raises `ValueError`
    - Test all returned records pass `normalize_jobs()` without schema errors (all HEALTH_COLUMNS present)
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.9, 2.10, 11.2_

  - [ ]* 4.2 Write property test: Property 5 — simulated job field completeness
    - `# Feature: simulated-incident-stress-test, Property 5: simulated job field completeness`
    - `@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))` with `@settings(max_examples=100)`
    - Assert every record from `inject_pipeline_scenario(name)` contains all HEALTH_COLUMNS fields
    - _Requirements: 2.6_

  - [ ]* 4.3 Write property test: Property 6 — simulated job contract compatibility
    - `# Feature: simulated-incident-stress-test, Property 6: simulated job contract compatibility`
    - `@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))` with `@settings(max_examples=100)`
    - Call `normalize_jobs(inject_pipeline_scenario(name))` and assert all HEALTH_COLUMNS are present
    - _Requirements: 2.7_

  - [ ]* 4.4 Write property test: Property 7 — unsupported pipeline scenario raises ValueError
    - `# Feature: simulated-incident-stress-test, Property 7: unsupported pipeline scenario raises ValueError`
    - `@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_PIPELINE_SCENARIOS))` with `@settings(max_examples=100)`
    - Assert `inject_pipeline_scenario(name)` raises `ValueError`
    - _Requirements: 2.5_

  - [ ]* 4.5 Write property test: Property 8 — all_healthy scenario invariant
    - `# Feature: simulated-incident-stress-test, Property 8: all_healthy scenario invariant`
    - No Hypothesis strategy needed — call `inject_pipeline_scenario("all_healthy")` and assert every record has `status == "success"` and `errors` is None
    - _Requirements: 2.9_

  - [ ]* 4.6 Write property test: Property 9 — scenario repeatability
    - `# Feature: simulated-incident-stress-test, Property 9: scenario repeatability`
    - `@given(name=st.sampled_from(SUPPORTED_PIPELINE_SCENARIOS))` with `@settings(max_examples=100)`
    - Call `inject_pipeline_scenario(name)` twice and assert both calls return equal records
    - _Requirements: 7.6_

- [x] 5. Implement `services/stress_test_service.py`
  - Import `inject_scenario` from `services/incident_simulator` and `inject_pipeline_scenario` from `services/pipeline_failure_simulator`
  - Implement `run_scenario(name: str) -> tuple[list[dict], list[dict]]`:
    - Calls `inject_scenario(name)` first; if that raises `ValueError`, re-raises immediately
    - Calls `inject_pipeline_scenario(name)`; if that raises `ValueError`, returns `(incidents, [])`
    - Raises `ValueError` with descriptive message if both simulators reject the name
  - Implement `evaluate_priority_order(items_df: pd.DataFrame) -> dict`:
    - Returns `{"passed": bool, "check_name": "priority_order", "details": {...}}` 
    - `passed=True` iff the row at index 0 has the highest `priority_score`
    - Returns `passed=False` with descriptive message when df is empty or missing `priority_score` column
  - Implement `evaluate_noise_suppression(items_df: pd.DataFrame) -> dict`:
    - Returns `{"passed": bool, "check_name": "noise_suppression", "details": {"low_medium_count": int, "message": str}}`
    - `passed=True` iff no rows have `severity` in `{"low", "medium"}`
  - Implement `evaluate_pipeline_visibility(automation_df: pd.DataFrame) -> dict`:
    - Returns `{"passed": bool, "check_name": "pipeline_visibility", "details": {"failed_count": int, "stale_count": int, "message": str}}`
    - `passed=True` iff at least one row has `health_category` in `{"Failed", "Stale"}`
  - Implement `evaluate_simulation_run(incidents_df: pd.DataFrame, automation_df: pd.DataFrame) -> dict`:
    - Returns empty-input result `{"passed": False, "check_name": "simulation_run", "details": {"message": "Empty input — no incidents or jobs to evaluate."}, "sub_results": []}` when both dfs are empty
    - Otherwise calls all three sub-evaluators and sets `passed=True` iff all three pass
    - Returns `{"passed": bool, "check_name": "simulation_run", "details": {"message": str}, "sub_results": [...]}`
  - No session state reads or writes anywhere in this module
  - Use `from __future__ import annotations`, type hints, and docstrings
  - _Requirements: 7.7, 7.8, 7.9, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 8.9, 8.10, 8.11, 8.12, 10.6_

- [x] 6. Write unit and property tests for `services/stress_test_service.py` in `tests/test_stress_test_service.py`
  - [x] 6.1 Write unit tests for `run_scenario`, `evaluate_priority_order`, `evaluate_noise_suppression`, `evaluate_pipeline_visibility`, and `evaluate_simulation_run`
    - Test `run_scenario("scenario_d_false_positive_flood")` returns incidents and jobs without raising
    - Test `run_scenario` with an unsupported name raises `ValueError`
    - Test `evaluate_priority_order` on a DataFrame sorted descending by `priority_score` returns `passed=True`
    - Test `evaluate_priority_order` on a DataFrame where the highest score is NOT at index 0 returns `passed=False`
    - Test `evaluate_priority_order` on empty DataFrame returns `passed=False` with non-empty `details["message"]`
    - Test `evaluate_noise_suppression` on a DataFrame with only critical/high severity returns `passed=True`
    - Test `evaluate_noise_suppression` on a DataFrame containing a "medium" row returns `passed=False`
    - Test `evaluate_pipeline_visibility` returns `passed=True` when input contains failed or stale jobs
    - Test `evaluate_pipeline_visibility` returns `passed=False` when all jobs are healthy
    - Test `evaluate_simulation_run` with empty DataFrames returns `passed=False` with non-empty `details["message"]`
    - Test `evaluate_simulation_run` with all-passing sub-inputs returns `passed=True`
    - Test `evaluate_simulation_run` with one failing sub-input returns `passed=False`
    - Construct all DataFrames directly — do not call simulator services in these tests
    - _Requirements: 7.7, 7.9, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.9, 8.10, 11.3, 11.4, 11.5_

  - [ ]* 6.2 Write property test: Property 12 — evaluate_priority_order correctness
    - `# Feature: simulated-incident-stress-test, Property 12: evaluate_priority_order correctness`
    - Use a Hypothesis strategy to build DataFrames with a `priority_score` column (integers or floats)
    - Sort the DataFrame descending by `priority_score` before calling `evaluate_priority_order`
    - Assert `result["passed"] is True`
    - `@settings(max_examples=100)`
    - _Requirements: 8.5_

  - [ ]* 6.3 Write property test: Property 13 — evaluate_noise_suppression correctness
    - `# Feature: simulated-incident-stress-test, Property 13: evaluate_noise_suppression correctness`
    - Build DataFrames with a `severity` column containing only values from `{"critical", "high"}`
    - Assert `evaluate_noise_suppression(df)["passed"] is True`
    - Also test: DataFrames containing at least one `"low"` or `"medium"` row return `passed=False`
    - `@settings(max_examples=100)`
    - _Requirements: 8.6_

  - [ ]* 6.4 Write property test: Property 14 — evaluate_pipeline_visibility correctness
    - `# Feature: simulated-incident-stress-test, Property 14: evaluate_pipeline_visibility correctness`
    - Build DataFrames with a `health_category` column containing at least one `"Failed"` or `"Stale"` value
    - Assert `evaluate_pipeline_visibility(df)["passed"] is True`
    - `@settings(max_examples=100)`
    - _Requirements: 8.7_

  - [ ]* 6.5 Write property test: Property 15 — Evaluation_Result shape invariant
    - `# Feature: simulated-incident-stress-test, Property 15: Evaluation_Result shape invariant`
    - For each evaluator, generate valid inputs and assert the returned dict always contains `passed` (bool), `check_name` (str), `details` (dict)
    - `@settings(max_examples=100)`
    - _Requirements: 8.8_

  - [ ]* 6.6 Write property test: Property 16 — evaluate_simulation_run all-pass rule
    - `# Feature: simulated-incident-stress-test, Property 16: evaluate_simulation_run all-pass rule`
    - Build pairs of DataFrames where all three sub-evaluator conditions are met; assert `evaluate_simulation_run` returns `passed=True`
    - Build pairs where at least one sub-evaluator condition fails; assert `passed=False`
    - `@settings(max_examples=100)`
    - _Requirements: 8.10_

  - [ ]* 6.7 Write property test: Property 17 — evaluate_priority_order idempotence
    - `# Feature: simulated-incident-stress-test, Property 17: evaluate_priority_order idempotence`
    - Call `evaluate_priority_order` twice on the same DataFrame and assert both calls return the same `passed` value
    - `@settings(max_examples=100)`
    - _Requirements: 8.11_

  - [ ]* 6.8 Write property test: Property 18 — run_scenario unsupported name raises ValueError
    - `# Feature: simulated-incident-stress-test, Property 18: run_scenario unsupported name raises ValueError`
    - `@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_STRESS_SCENARIOS))` with `@settings(max_examples=100)`
    - Assert `run_scenario(name)` raises `ValueError`
    - _Requirements: 7.9_

- [x] 7. Add `hypothesis` to `requirements.txt`
  - Append `hypothesis` on its own line in `requirements.txt`
  - _Requirements: 11.1, 11.2, 11.3_

- [x] 8. Checkpoint — ensure all service tests pass
  - Run `pytest tests/test_incident_simulator.py tests/test_pipeline_failure_simulator.py tests/test_stress_test_service.py -v` and confirm all tests pass without network access or credentials.
  - Ask the user if any questions arise before proceeding to UI components.

- [x] 9. Implement `app/components/simulation_panel.py`
  - Guard the entire render body: only render when `is_debug_mode()` returns `True` or `st.session_state.get("command_mode", False)` is `True`; return immediately otherwise
  - Initialise all session state keys with `st.session_state.setdefault(...)` before rendering controls:
    - `simulation_mode` → `False`
    - `simulation_scenario` → `"scenario_a_critical_normal"`
    - `simulation_incident_count` → `5`
    - `simulation_pipeline_failures` → `False`
    - `simulation_action_log` → `[]`
  - Render inside `st.sidebar.expander("🧪 Simulation Controls", expanded=False)`:
    - `st.toggle` for Simulation Mode → `simulation_mode`
    - `st.selectbox` for Active Scenario (list all six stress-test scenario names) → `simulation_scenario`
    - `st.number_input` for Incident Count (min=1, max=100) → `simulation_incident_count`
    - `st.toggle` for Inject Pipeline Failures → `simulation_pipeline_failures`
    - `st.button("Reset Simulation")` — on click, delete all five session state keys (they will be re-initialised on next render)
  - Wrap entire function body in `try/except Exception`; on error call `logger.error(...)` and `st.sidebar.error("Simulation panel unavailable.")`
  - Use `from __future__ import annotations`, `logging`, type hints, and docstring
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.9, 3.11, 6.6, 10.2, 10.3_

- [x] 10. Implement `app/components/scenario_results.py`
  - Implement `render_scenario_results(eval_result: dict | None) -> None`
  - When `eval_result` is `None` or empty dict: render `st.info("No simulation run active.")` and return
  - Otherwise render:
    - Overall PASS/FAIL status using `st.success("✅ PASS — All checks passed.")` or `st.error("❌ FAIL — One or more checks failed.")`
    - A summary table or metric row showing: scenario name, incident count, failed job count, stale job count, top-ranked item identifier (all sourced from `eval_result["details"]` with `.get(key, "—")` fallbacks)
    - Per-check pass/fail rows from `eval_result.get("sub_results", [])` — show `check_name` and a ✅/❌ indicator
    - Identify which specific checks failed when overall is FAIL
  - Never display Live_Data records or real incident identifiers
  - Use `from __future__ import annotations`, type hints, and docstring
  - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_

- [x] 11. Add simulation banner inline to all pages
  - In each of the six page files (`app/pages/1_Executive_Overview.py` through `app/pages/6_Automation_Health.py`), add an inline `render_simulation_banner()` call at the top of the page body (after `render_freshness_banner()`, before page-specific content)
  - Implement `render_simulation_banner()` as a module-level function directly in each page file OR extract it to a shared location — prefer a single shared helper in `app/components/simulation_panel.py` to avoid duplication:
    - Read `st.session_state.get("simulation_mode", False)`
    - If `True`: render `st.info("🔵 SIMULATION MODE ACTIVE — Scenario: {scenario} | Incidents: {count}")` using blue `st.info` (distinct from red/yellow/green trust banners)
    - If `False`: no-op
  - The banner must NOT replace or suppress `render_freshness_banner()` — both render when applicable
  - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

- [x] 12. Final checkpoint — ensure all tests pass
  - Run `pytest tests/ -v` and confirm the full test suite passes.
  - Ask the user if any questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Property tests require `hypothesis` in `requirements.txt` (Task 7)
- All simulator services must have zero imports from `integrations/opencti_client.py` or `integrations/xsoar_client.py`
- `stress_test_service.py` must have zero session state reads or writes
- Simulation banner uses `st.info` (blue) to distinguish from `st.error`/`st.warning`/`st.success` trust banners
- Each property test must include the tag comment: `# Feature: simulated-incident-stress-test, Property N: ...`
- Hypothesis `@settings(max_examples=100)` minimum on all property tests
