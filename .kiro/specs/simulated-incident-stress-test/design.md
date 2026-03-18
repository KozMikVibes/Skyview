# Design Document: Simulated Incident and Stress-Test Framework

## Overview

The Simulated Incident and Stress-Test Framework adds a controlled synthetic testing layer to Skyview. It enables operators and engineers to validate Command Mode behavior, priority scoring, noise suppression, and pipeline trust signals under realistic incident conditions — without touching live data or external integrations.

The framework is composed of three service modules, two UI components, and a set of predefined scenarios. All simulation logic is strictly isolated from live data paths. Simulated data is injected as an additive overlay within the page render path; it never overwrites live session state keys or integration caches.

The design follows the existing layered architecture: services handle all logic, components handle all rendering, and pages remain thin orchestrators.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  Presentation Layer                                             │
│  app/components/simulation_panel.py  (sidebar controls)        │
│  app/components/scenario_results.py  (run summary display)     │
│  Simulation banner (inline on every page)                       │
└────────────────────────┬────────────────────────────────────────┘
                         │ reads session state, calls services
┌────────────────────────▼────────────────────────────────────────┐
│  Services Layer                                                 │
│  services/stress_test_service.py   (evaluation harness)        │
│  services/incident_simulator.py    (synthetic incident gen)    │
│  services/pipeline_failure_simulator.py  (synthetic job gen)   │
└────────────────────────┬────────────────────────────────────────┘
                         │ conforms to existing contracts
┌────────────────────────▼────────────────────────────────────────┐
│  Existing Contracts (read-only)                                 │
│  services/incident_service.py      INCIDENT_COLUMNS            │
│  services/automation_health_service.py  HEALTH_COLUMNS         │
└─────────────────────────────────────────────────────────────────┘
```

### Key Architectural Decisions

**No imports from integrations/ in simulator services.** The simulators are pure data factories. They have no dependency on `integrations/opencti_client.py` or `integrations/xsoar_client.py`. This guarantees tests pass without credentials or network access.

**Stress_Test_Service is a pure-function module.** `stress_test_service.py` accepts DataFrames as arguments and returns result dicts. It reads no session state and writes no session state. This makes it trivially testable and reusable.

**Simulation data is an overlay, not a replacement.** When Simulation_Mode is active, pages receive simulated data alongside (or scoped in place of) live data within the render path. The live session state keys (`incidents_df`, `jobs_df`, etc.) are never mutated.

**Simulation_Panel visibility is gated.** The panel renders only when `is_debug_mode()` returns `True` or `st.session_state["command_mode"]` is `True`. This prevents accidental activation in production views.


## Components and Interfaces

### services/incident_simulator.py

Generates synthetic incident records conforming to the Incidents data contract.

```python
def generate_simulated_incident() -> dict:
    """Return a single synthetic incident dictionary with all required fields."""

def inject_incidents(n: int = 5) -> list[dict]:
    """Return a list of exactly n synthetic incident dictionaries."""

def inject_scenario(name: str) -> list[dict]:
    """Return synthetic incidents for the named scenario.
    
    Raises ValueError for unsupported scenario names.
    Supported: petitpotam_dc_auth, credential_dumping, beaconing_detected,
               smb_lateral_movement, false_positive_flood, visibility_compromised
    """
```

Each record produced by `generate_simulated_incident()` includes all INCIDENT_COLUMNS fields plus simulation-only fields:

| Field | Type | Notes |
|---|---|---|
| `incident_id` | str | Simulation-scoped ID (e.g. `sim-001`) |
| `timestamp` | str (ISO 8601) | UTC generation time |
| `source_system` | str | Simulated source (e.g. `"Simulated EDR"`) |
| `event_type` | str | e.g. `"alert"`, `"detection"` |
| `severity` | str | `critical`, `high`, `medium`, `low` |
| `mitre_technique` | str | Single technique ID (e.g. `"T1003.001"`) |
| `confidence` | int | 0–100 |
| `summary` | str | Human-readable description |
| `related_job_failure` | str \| None | Job name if correlated with a pipeline failure |
| `observed_last_minutes` | int | Lookback window for the simulated event |
| `actor_or_campaign` | str \| None | Threat actor or campaign name, may be null |
| `recommended_action_seed` | str | Seed text for mock action suggestions |

The INCIDENT_COLUMNS fields (`id`, `name`, `severity`, `status`, `sourceBrand`, `owner`, `created`, `closed`, `mttd_minutes`, `mttr_minutes`, `mitre_techniques`, `alert_source`) are populated from the simulation-only fields so that `normalize_incidents()` accepts the record without schema errors.

### services/pipeline_failure_simulator.py

Generates synthetic automation health records conforming to the Automation Health data contract.

```python
def simulate_pipeline_failures() -> list[dict]:
    """Return a default list of synthetic job health dictionaries."""

def inject_pipeline_scenario(name: str) -> list[dict]:
    """Return synthetic jobs for the named pipeline scenario.
    
    Raises ValueError for unsupported scenario names.
    Supported: xsoar_sync_failed, opencti_stale, threat_feed_upstream_error,
               dashboard_cache_stale, mixed_degradation, all_healthy
    """
```

Each record includes all HEALTH_COLUMNS fields: `job_name`, `source_system`, `status`, `last_run`, `last_success`, `duration_seconds`, `records_processed`, `errors`, `freshness_threshold_minutes`. Records are constructed so that `normalize_jobs()` and `enrich_health()` accept them without modification.

### services/stress_test_service.py

Pure-function evaluation harness. No session state reads or writes.

```python
def run_scenario(name: str) -> tuple[list[dict], list[dict]]:
    """Call inject_scenario and inject_pipeline_scenario with the same name.
    
    Returns (incidents, jobs). If the pipeline scenario is not found, returns
    (incidents, []). Raises ValueError if both simulators reject the name.
    """

def evaluate_priority_order(items_df: pd.DataFrame) -> dict:
    """Verify the highest priority_score item appears first.
    
    Returns: {"passed": bool, "check_name": str, "details": dict}
    """

def evaluate_noise_suppression(items_df: pd.DataFrame) -> dict:
    """Verify no low/medium severity items remain after suppression.
    
    Returns: {"passed": bool, "check_name": str, "details": dict}
    """

def evaluate_pipeline_visibility(automation_df: pd.DataFrame) -> dict:
    """Verify at least one Failed or Stale job is present.
    
    Returns: {"passed": bool, "check_name": str, "details": dict}
    """

def evaluate_simulation_run(
    incidents_df: pd.DataFrame,
    automation_df: pd.DataFrame,
) -> dict:
    """Run all three evaluators and return a combined result.
    
    passed=True iff ALL three sub-evaluators pass.
    Returns: {"passed": bool, "check_name": str, "details": dict, "sub_results": list[dict]}
    """
```

### app/components/simulation_panel.py

Sidebar control panel. Rendered only when `is_debug_mode()` or `st.session_state["command_mode"]` is `True`.

```python
def render_simulation_panel() -> None:
    """Render simulation controls in the sidebar.
    
    Manages session state keys:
      simulation_mode (bool)
      simulation_scenario (str)
      simulation_incident_count (int)
      simulation_pipeline_failures (bool)
      simulation_action_log (list[dict])
    """
```

Controls exposed:
- Toggle: Enable Simulation Mode → `simulation_mode`
- Selectbox: Active Scenario → `simulation_scenario`
- Number input: Incident Count → `simulation_incident_count`
- Toggle: Inject Pipeline Failures → `simulation_pipeline_failures`
- Button: Reset — clears all four state keys and `simulation_action_log`

### app/components/scenario_results.py

Displays the Evaluation_Result for the current simulation run.

```python
def render_scenario_results(eval_result: dict | None) -> None:
    """Render the scenario run summary.
    
    Shows: scenario name, incident count, failed/stale job counts,
    top-ranked item ID, per-check pass/fail status, overall PASS/FAIL.
    Renders an explicit empty state when eval_result is None or empty.
    """
```


## Data Models

### Session State Keys

All simulation state is namespaced under dedicated keys that do not overlap with any existing session state keys used by live components.

| Key | Type | Default | Description |
|---|---|---|---|
| `simulation_mode` | bool | `False` | Master toggle for simulation overlay |
| `simulation_scenario` | str | `"scenario_a_critical_normal"` | Active scenario name |
| `simulation_incident_count` | int | `5` | Number of incidents to inject |
| `simulation_pipeline_failures` | bool | `False` | Whether to inject pipeline failures |
| `simulation_action_log` | list[dict] | `[]` | Append-only log of mock operator actions |

The `simulation_action_log` is stored under a key distinct from the real operator log. Each entry has the shape:

```python
{
    "action_type": str,       # e.g. "acknowledge", "escalate", "close"
    "incident_id": str,       # Simulated_Incident ID (e.g. "sim-003")
    "timestamp": str,         # UTC ISO 8601
    "simulated": True,        # Always True — never omitted
}
```

### Scenario Mapping

Stress-test scenarios map to combinations of incident and pipeline scenarios:

| Scenario Name | Incident Scenario | Pipeline Scenario |
|---|---|---|
| `scenario_a_critical_normal` | `petitpotam_dc_auth` (1 critical) | `all_healthy` |
| `scenario_b_critical_pipeline_failure` | `credential_dumping` (1 critical) | `xsoar_sync_failed` + `threat_feed_upstream_error` |
| `scenario_c_signal_overload` | 50 mixed-severity incidents | `all_healthy` |
| `scenario_d_false_positive_flood` | `false_positive_flood` (≥10 medium + 1 critical) | `all_healthy` |
| `scenario_e_visibility_compromised` | `visibility_compromised` (no major incidents) | `mixed_degradation` |
| `scenario_f_recency_conflict` | `smb_lateral_movement` (older critical) + `beaconing_detected` (newer high) | `all_healthy` |

`run_scenario(name)` dispatches to both simulators using the same name. The incident simulator and pipeline simulator each maintain their own internal dispatch tables keyed on scenario name.

### Evaluation_Result Schema

Every evaluator function returns a dict conforming to this shape:

```python
{
    "passed": bool,
    "check_name": str,          # e.g. "priority_order", "noise_suppression"
    "details": {
        "message": str,         # Human-readable summary
        # check-specific fields, e.g.:
        "top_item_id": str,     # evaluate_priority_order
        "low_medium_count": int, # evaluate_noise_suppression
        "failed_count": int,    # evaluate_pipeline_visibility
        "stale_count": int,     # evaluate_pipeline_visibility
    }
}
```

`evaluate_simulation_run` returns an extended shape:

```python
{
    "passed": bool,             # True iff ALL sub-results passed
    "check_name": "simulation_run",
    "details": {"message": str},
    "sub_results": [            # One entry per sub-evaluator
        {"passed": bool, "check_name": str, "details": dict},
        ...
    ]
}
```


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: inject_incidents count invariant

*For any* positive integer `n`, calling `inject_incidents(n)` must return a list of exactly `n` records.

**Validates: Requirements 1.2, 1.11**

---

### Property 2: Simulated incident field completeness

*For any* call to `generate_simulated_incident()` or `inject_incidents(n)`, every returned record must contain all required simulation fields: `incident_id`, `timestamp`, `source_system`, `event_type`, `severity`, `mitre_technique`, `confidence`, `summary`, `related_job_failure`, `observed_last_minutes`, `actor_or_campaign`, `recommended_action_seed`.

**Validates: Requirements 1.7, 1.8**

---

### Property 3: Simulated incident contract compatibility

*For any* list of records returned by the Incident_Simulator, passing them to `normalize_incidents()` must produce a DataFrame with all INCIDENT_COLUMNS present and no schema errors.

**Validates: Requirements 1.9**

---

### Property 4: Unsupported incident scenario raises ValueError

*For any* string that is not in the set of supported incident scenario names, calling `inject_scenario(name)` must raise a `ValueError`.

**Validates: Requirements 1.6**

---

### Property 5: Simulated job field completeness

*For any* call to `simulate_pipeline_failures()` or `inject_pipeline_scenario(name)`, every returned record must contain all HEALTH_COLUMNS fields: `job_name`, `source_system`, `status`, `last_run`, `last_success`, `duration_seconds`, `records_processed`, `errors`, `freshness_threshold_minutes`.

**Validates: Requirements 2.6**

---

### Property 6: Simulated job contract compatibility

*For any* list of records returned by the Pipeline_Failure_Simulator, passing them to `normalize_jobs()` must produce a DataFrame with all HEALTH_COLUMNS present and no schema errors.

**Validates: Requirements 2.7**

---

### Property 7: Unsupported pipeline scenario raises ValueError

*For any* string that is not in the set of supported pipeline scenario names, calling `inject_pipeline_scenario(name)` must raise a `ValueError`.

**Validates: Requirements 2.5**

---

### Property 8: all_healthy scenario invariant

*For any* record in the list returned by `inject_pipeline_scenario("all_healthy")`, the `status` field must equal `"success"` and the `errors` field must be null.

**Validates: Requirements 2.9**

---

### Property 9: Scenario repeatability (idempotence)

*For any* supported scenario name, calling `inject_scenario(name)` twice in succession with no intervening state changes must return records that are equal in content.

**Validates: Requirements 7.6**

---

### Property 10: Mock action log entry shape

*For any* operator action invoked against a Simulated_Incident during Simulation_Mode, the corresponding entry appended to `simulation_action_log` must contain `action_type` (str), `timestamp` (str), `incident_id` (str), and `simulated` equal to `True`.

**Validates: Requirements 6.1, 6.2**

---

### Property 11: Mock action log append invariant

*For any* sequence of N distinct actions invoked against simulated incidents, the `simulation_action_log` must contain exactly N entries after all actions complete.

**Validates: Requirements 6.4**

---

### Property 12: evaluate_priority_order correctness

*For any* non-empty DataFrame with a `priority_score` column, `evaluate_priority_order` must return `passed=True` if and only if the row with the highest `priority_score` value appears at index 0.

**Validates: Requirements 8.5**

---

### Property 13: evaluate_noise_suppression correctness

*For any* DataFrame, `evaluate_noise_suppression` must return `passed=True` if and only if no rows have `severity` equal to `"low"` or `"medium"`.

**Validates: Requirements 8.6**

---

### Property 14: evaluate_pipeline_visibility correctness

*For any* DataFrame containing at least one row with `health_category` equal to `"Failed"` or `"Stale"`, `evaluate_pipeline_visibility` must return `passed=True`.

**Validates: Requirements 8.7**

---

### Property 15: Evaluation_Result shape invariant

*For any* call to any evaluator function (`evaluate_priority_order`, `evaluate_noise_suppression`, `evaluate_pipeline_visibility`, `evaluate_simulation_run`), the returned dict must contain the keys `passed` (bool), `check_name` (str), and `details` (dict).

**Validates: Requirements 8.8**

---

### Property 16: evaluate_simulation_run all-pass rule

*For any* pair of non-empty DataFrames, `evaluate_simulation_run` must return `passed=True` if and only if all three sub-evaluators (`evaluate_priority_order`, `evaluate_noise_suppression`, `evaluate_pipeline_visibility`) each return `passed=True`.

**Validates: Requirements 8.10**

---

### Property 17: evaluate_priority_order idempotence

*For any* DataFrame, calling `evaluate_priority_order` twice on the same input must return the same `passed` value both times.

**Validates: Requirements 8.11**

---

### Property 18: run_scenario unsupported name raises ValueError

*For any* string that is not a valid scenario name for either simulator, calling `run_scenario(name)` must raise a `ValueError`.

**Validates: Requirements 7.9**


## Error Handling

### Simulator Services

- `inject_scenario` and `inject_pipeline_scenario` raise `ValueError` with a message of the form `"Unsupported scenario: '{name}'. Supported scenarios: {list}"` for any unrecognised name. They never return partial results or silently fall back to a default scenario.
- `inject_incidents(n)` raises `ValueError` if `n < 1`.
- All simulator functions are deterministic and raise no exceptions for valid inputs.

### Stress_Test_Service

- `evaluate_simulation_run` called with empty DataFrames returns `{"passed": False, "check_name": "simulation_run", "details": {"message": "Empty input — no incidents or jobs to evaluate."}, "sub_results": []}`. It never raises on empty input.
- `run_scenario` catches `ValueError` from the pipeline simulator when the scenario name is valid for incidents but absent from the pipeline dispatch table, and returns `(incidents, [])` in that case. If both simulators reject the name, it re-raises `ValueError`.
- Individual evaluators (`evaluate_priority_order`, etc.) return `passed=False` with a descriptive `details["message"]` when the input DataFrame is empty or missing required columns, rather than raising.

### Simulation_Panel

- `render_simulation_panel` wraps its body in a `try/except` block. On any unhandled exception it logs the error and renders an `st.error(...)` message rather than propagating the exception to the page. This satisfies Requirement 3.11.
- Session state keys are initialised to safe defaults on first access using `st.session_state.setdefault(...)` so the panel is safe to call before any simulation has been configured.

### Simulation Banner

- The banner reads `st.session_state.get("simulation_mode", False)` — it never raises if the key is absent.
- Banner rendering is a pure read of session state; it has no failure modes beyond the key being absent (handled by the default).

### Scenario_Results_View

- `render_scenario_results(None)` renders an explicit empty state: `"No simulation run active."` It never raises on null or empty input.
- Missing keys in the `eval_result` dict are handled with `.get(key, default)` throughout the component.


## Testing Strategy

### Dual Testing Approach

Unit tests cover specific examples, scenario compositions, and error conditions. Property-based tests verify universal invariants across generated inputs. Both are required — unit tests catch concrete scenario bugs, property tests verify general correctness across the input space.

Property-based testing uses **Hypothesis** (the standard Python PBT library). Each property test runs a minimum of 100 iterations. No new dependencies are required beyond adding `hypothesis` to the test requirements.

### Unit Tests

**tests/test_incident_simulator.py**

- Each of the six supported scenario names returns records with the expected composition (severity distribution, field values, count).
- `inject_scenario("petitpotam_dc_auth")` returns records with `mitre_technique` referencing NTLM/Kerberos techniques.
- `inject_scenario("false_positive_flood")` returns ≥10 medium-severity records and exactly 1 critical-severity record.
- `inject_scenario("visibility_compromised")` returns records with no critical or high severity.
- `inject_scenario` with an unsupported name raises `ValueError`.
- `inject_incidents(n)` for n=1, n=5, n=50 returns exactly n records.

**tests/test_pipeline_failure_simulator.py**

- Each of the six supported pipeline scenario names returns records with the expected health states.
- `inject_pipeline_scenario("all_healthy")` returns only `status="success"` records with null errors.
- `inject_pipeline_scenario("xsoar_sync_failed")` returns at least one record with `source_system="XSOAR"` and `status="failed"`.
- `inject_pipeline_scenario("mixed_degradation")` returns at least one failed and one stale record.
- `inject_pipeline_scenario` with an unsupported name raises `ValueError`.
- All returned records pass `normalize_jobs()` without schema errors.

**tests/test_stress_test_service.py**

- `run_scenario("scenario_d_false_positive_flood")` followed by `evaluate_priority_order` on a scored DataFrame ranks the critical item above all medium items.
- `evaluate_pipeline_visibility` returns `passed=True` when the input contains failed or stale jobs.
- `evaluate_simulation_run` with empty DataFrames returns `passed=False` with a non-empty `details["message"]`.
- `evaluate_simulation_run` with all-passing sub-inputs returns `passed=True`.
- `evaluate_simulation_run` with one failing sub-input returns `passed=False`.
- `run_scenario` with an unsupported name raises `ValueError`.

### Property-Based Tests

Each property test is tagged with a comment referencing the design property it validates.
Tag format: `# Feature: simulated-incident-stress-test, Property {N}: {property_text}`

**tests/test_incident_simulator.py** (property tests)

```python
# Feature: simulated-incident-stress-test, Property 1: inject_incidents count invariant
@given(n=st.integers(min_value=1, max_value=100))
def test_inject_incidents_count(n):
    assert len(inject_incidents(n)) == n

# Feature: simulated-incident-stress-test, Property 2: simulated incident field completeness
@given(n=st.integers(min_value=1, max_value=20))
def test_incident_field_completeness(n):
    for record in inject_incidents(n):
        for field in REQUIRED_SIM_FIELDS:
            assert field in record

# Feature: simulated-incident-stress-test, Property 3: simulated incident contract compatibility
@given(n=st.integers(min_value=1, max_value=20))
def test_incident_contract_compatibility(n):
    df = normalize_incidents(inject_incidents(n))
    for col in INCIDENT_COLUMNS:
        assert col in df.columns

# Feature: simulated-incident-stress-test, Property 4: unsupported incident scenario raises ValueError
@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_INCIDENT_SCENARIOS))
def test_unsupported_incident_scenario(name):
    with pytest.raises(ValueError):
        inject_scenario(name)
```

**tests/test_pipeline_failure_simulator.py** (property tests)

```python
# Feature: simulated-incident-stress-test, Property 5: simulated job field completeness
# Feature: simulated-incident-stress-test, Property 6: simulated job contract compatibility
# Feature: simulated-incident-stress-test, Property 7: unsupported pipeline scenario raises ValueError
# Feature: simulated-incident-stress-test, Property 8: all_healthy scenario invariant
# Feature: simulated-incident-stress-test, Property 9: scenario repeatability
```

**tests/test_stress_test_service.py** (property tests)

```python
# Feature: simulated-incident-stress-test, Property 12: evaluate_priority_order correctness
@given(df=dataframes_with_priority_score())
def test_priority_order_correctness(df):
    result = evaluate_priority_order(df.sort_values("priority_score", ascending=False))
    assert result["passed"] is True

# Feature: simulated-incident-stress-test, Property 13: evaluate_noise_suppression correctness
# Feature: simulated-incident-stress-test, Property 14: evaluate_pipeline_visibility correctness
# Feature: simulated-incident-stress-test, Property 15: Evaluation_Result shape invariant
# Feature: simulated-incident-stress-test, Property 16: evaluate_simulation_run all-pass rule
# Feature: simulated-incident-stress-test, Property 17: evaluate_priority_order idempotence
# Feature: simulated-incident-stress-test, Property 18: run_scenario unsupported name raises ValueError
```

### Test Isolation Requirements

- All simulation service tests must pass with no network access and no credentials.
- No test may import from `integrations/opencti_client.py` or `integrations/xsoar_client.py`.
- Tests for `stress_test_service` construct DataFrames directly — they do not call simulator services (keeping the evaluation harness independently testable).
- Hypothesis settings: `@settings(max_examples=100)` minimum on all property tests.
