from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from services.incident_simulator import (
    REQUIRED_SIM_FIELDS,
    SUPPORTED_INCIDENT_SCENARIOS,
    generate_simulated_incident,
    inject_incidents,
    inject_scenario,
)
from services.incident_service import INCIDENT_COLUMNS, normalize_incidents


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _all_required_fields_present(record: dict) -> bool:
    return all(f in record for f in REQUIRED_SIM_FIELDS)


def _severities(records: list[dict]) -> list[str]:
    return [r["severity"].lower() for r in records]


# ---------------------------------------------------------------------------
# generate_simulated_incident
# ---------------------------------------------------------------------------

class TestGenerateSimulatedIncident:
    def test_returns_dict(self):
        record = generate_simulated_incident()
        assert isinstance(record, dict)

    def test_all_required_fields_present(self):
        record = generate_simulated_incident()
        assert _all_required_fields_present(record)

    def test_incident_columns_compatible(self):
        df = normalize_incidents([generate_simulated_incident()])
        for col in INCIDENT_COLUMNS:
            assert col in df.columns


# ---------------------------------------------------------------------------
# inject_incidents
# ---------------------------------------------------------------------------

class TestInjectIncidents:
    def test_default_returns_five(self):
        assert len(inject_incidents()) == 5

    def test_returns_exactly_one(self):
        assert len(inject_incidents(1)) == 1

    def test_returns_exactly_fifty(self):
        assert len(inject_incidents(50)) == 50

    def test_raises_on_zero(self):
        with pytest.raises(ValueError):
            inject_incidents(0)

    def test_raises_on_negative(self):
        with pytest.raises(ValueError):
            inject_incidents(-1)

    def test_all_records_have_required_fields(self):
        for record in inject_incidents(5):
            assert _all_required_fields_present(record)

    def test_normalize_incidents_compatible(self):
        df = normalize_incidents(inject_incidents(5))
        for col in INCIDENT_COLUMNS:
            assert col in df.columns


# ---------------------------------------------------------------------------
# inject_scenario — supported names
# ---------------------------------------------------------------------------

class TestInjectScenarioPetitpotam:
    def test_returns_records(self):
        records = inject_scenario("petitpotam_dc_auth")
        assert len(records) >= 1

    def test_contains_ntlm_or_kerberos_technique(self):
        records = inject_scenario("petitpotam_dc_auth")
        techniques = [r["mitre_technique"] for r in records]
        assert any(t in ("T1557.001", "T1558") for t in techniques)

    def test_has_critical_severity(self):
        records = inject_scenario("petitpotam_dc_auth")
        assert any(r["severity"] == "critical" for r in records)

    def test_all_fields_present(self):
        for record in inject_scenario("petitpotam_dc_auth"):
            assert _all_required_fields_present(record)


class TestInjectScenarioCredentialDumping:
    def test_returns_records(self):
        assert len(inject_scenario("credential_dumping")) >= 1

    def test_has_critical_severity(self):
        records = inject_scenario("credential_dumping")
        assert any(r["severity"] == "critical" for r in records)

    def test_all_fields_present(self):
        for record in inject_scenario("credential_dumping"):
            assert _all_required_fields_present(record)


class TestInjectScenarioBeaconingDetected:
    def test_returns_records(self):
        assert len(inject_scenario("beaconing_detected")) >= 1

    def test_has_high_severity(self):
        records = inject_scenario("beaconing_detected")
        assert any(r["severity"] == "high" for r in records)

    def test_all_fields_present(self):
        for record in inject_scenario("beaconing_detected"):
            assert _all_required_fields_present(record)


class TestInjectScenarioSmbLateralMovement:
    def test_returns_records(self):
        assert len(inject_scenario("smb_lateral_movement")) >= 1

    def test_has_critical_severity(self):
        records = inject_scenario("smb_lateral_movement")
        assert any(r["severity"] == "critical" for r in records)

    def test_older_timestamp(self):
        # smb_lateral_movement uses _OLDER timestamp for recency conflict scenario
        records = inject_scenario("smb_lateral_movement")
        assert any("06:00" in r["timestamp"] for r in records)

    def test_all_fields_present(self):
        for record in inject_scenario("smb_lateral_movement"):
            assert _all_required_fields_present(record)


class TestInjectScenarioFalsePositiveFlood:
    def test_returns_at_least_eleven_records(self):
        records = inject_scenario("false_positive_flood")
        assert len(records) >= 11

    def test_exactly_one_critical(self):
        records = inject_scenario("false_positive_flood")
        assert _severities(records).count("critical") == 1

    def test_at_least_ten_medium(self):
        records = inject_scenario("false_positive_flood")
        assert _severities(records).count("medium") >= 10

    def test_all_fields_present(self):
        for record in inject_scenario("false_positive_flood"):
            assert _all_required_fields_present(record)


class TestInjectScenarioVisibilityCompromised:
    def test_returns_records(self):
        assert len(inject_scenario("visibility_compromised")) >= 1

    def test_no_critical_or_high(self):
        records = inject_scenario("visibility_compromised")
        sevs = _severities(records)
        assert "critical" not in sevs
        assert "high" not in sevs

    def test_all_fields_present(self):
        for record in inject_scenario("visibility_compromised"):
            assert _all_required_fields_present(record)


# ---------------------------------------------------------------------------
# inject_scenario — unsupported name
# ---------------------------------------------------------------------------

class TestInjectScenarioUnsupported:
    def test_raises_value_error(self):
        with pytest.raises(ValueError, match="Unsupported scenario"):
            inject_scenario("not_a_real_scenario")

    def test_error_message_lists_supported(self):
        with pytest.raises(ValueError) as exc_info:
            inject_scenario("bogus")
        assert "petitpotam_dc_auth" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Property 1: inject_incidents count invariant
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 1: inject_incidents count invariant
@given(n=st.integers(min_value=1, max_value=100))
@settings(max_examples=100)
def test_inject_incidents_count_invariant(n: int) -> None:
    assert len(inject_incidents(n)) == n


# ---------------------------------------------------------------------------
# Property 2: simulated incident field completeness
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 2: simulated incident field completeness
@given(n=st.integers(min_value=1, max_value=20))
@settings(max_examples=100)
def test_incident_field_completeness(n: int) -> None:
    for record in inject_incidents(n):
        for field in REQUIRED_SIM_FIELDS:
            assert field in record, f"Missing field '{field}' in record"


# ---------------------------------------------------------------------------
# Property 3: simulated incident contract compatibility
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 3: simulated incident contract compatibility
@given(n=st.integers(min_value=1, max_value=20))
@settings(max_examples=100)
def test_incident_contract_compatibility(n: int) -> None:
    df = normalize_incidents(inject_incidents(n))
    for col in INCIDENT_COLUMNS:
        assert col in df.columns, f"Missing INCIDENT_COLUMNS column '{col}'"


# ---------------------------------------------------------------------------
# Property 4: unsupported incident scenario raises ValueError
# ---------------------------------------------------------------------------

# Feature: simulated-incident-stress-test, Property 4: unsupported incident scenario raises ValueError
@given(name=st.text(min_size=1).filter(lambda s: s not in SUPPORTED_INCIDENT_SCENARIOS))
@settings(max_examples=100)
def test_unsupported_incident_scenario_raises(name: str) -> None:
    with pytest.raises(ValueError):
        inject_scenario(name)
