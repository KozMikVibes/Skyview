from __future__ import annotations

"""Synthetic incident generator for the Simulated Incident and Stress-Test Framework.

All functions are pure data factories — no imports from integrations/ and no
session state reads or writes.  Every scenario is deterministic so that
stress-test runs are repeatable.
"""

from datetime import datetime, timezone
from typing import Any

REQUIRED_SIM_FIELDS: list[str] = [
    "incident_id",
    "timestamp",
    "source_system",
    "event_type",
    "severity",
    "mitre_technique",
    "confidence",
    "summary",
    "related_job_failure",
    "observed_last_minutes",
    "actor_or_campaign",
    "recommended_action_seed",
    # INCIDENT_COLUMNS-compatible fields
    "id",
    "name",
    "status",
    "sourceBrand",
    "owner",
    "created",
    "closed",
    "mttd_minutes",
    "mttr_minutes",
    "mitre_techniques",
    "alert_source",
]

SUPPORTED_INCIDENT_SCENARIOS: list[str] = [
    "petitpotam_dc_auth",
    "credential_dumping",
    "beaconing_detected",
    "smb_lateral_movement",
    "false_positive_flood",
    "visibility_compromised",
]

# Exported so stress_test_service can build composite scenarios without
# duplicating timestamp constants or the record factory.
NOW_TIMESTAMP = "2026-03-17T12:00:00+00:00"
OLDER_TIMESTAMP = "2026-03-17T06:00:00+00:00"

_NOW = NOW_TIMESTAMP
_OLDER = OLDER_TIMESTAMP


def make_incident(
    incident_id: str,
    severity: str,
    mitre_technique: str,
    summary: str,
    event_type: str = "alert",
    source_system: str = "Simulated EDR",
    confidence: int = 85,
    related_job_failure: str | None = None,
    observed_last_minutes: int = 60,
    actor_or_campaign: str | None = None,
    recommended_action_seed: str = "Investigate and contain",
    timestamp: str = _NOW,
    status: str = "active",
    owner: str = "sim-analyst",
    mttd_minutes: float = 5.0,
    mttr_minutes: float | None = None,
    closed: str | None = None,
) -> dict[str, Any]:
    """Build a single synthetic incident record with all required fields."""
    return {
        # Simulation-only fields
        "incident_id": incident_id,
        "timestamp": timestamp,
        "source_system": source_system,
        "event_type": event_type,
        "severity": severity,
        "mitre_technique": mitre_technique,
        "confidence": confidence,
        "summary": summary,
        "related_job_failure": related_job_failure,
        "observed_last_minutes": observed_last_minutes,
        "actor_or_campaign": actor_or_campaign,
        "recommended_action_seed": recommended_action_seed,
        # INCIDENT_COLUMNS-compatible fields
        "id": incident_id,
        "name": summary,
        "status": status,
        "sourceBrand": source_system,
        "owner": owner,
        "created": timestamp,
        "closed": closed,
        "mttd_minutes": mttd_minutes,
        "mttr_minutes": mttr_minutes,
        "mitre_techniques": [mitre_technique],
        "alert_source": source_system,
    }


# Keep private alias for internal scenario functions
_make_incident = make_incident


def generate_simulated_incident() -> dict[str, Any]:
    """Return a single synthetic incident dictionary with all required fields."""
    return _make_incident(
        incident_id="sim-001",
        severity="high",
        mitre_technique="T1059.001",
        summary="Simulated PowerShell execution detected",
        actor_or_campaign="SimActor",
    )


def inject_incidents(n: int = 5) -> list[dict[str, Any]]:
    """Return a list of exactly n synthetic incident dictionaries.

    Raises ValueError if n < 1.
    """
    if n < 1:
        raise ValueError(f"n must be >= 1, got {n}")
    severities = ["critical", "high", "medium", "low"]
    techniques = ["T1059.001", "T1003.001", "T1071.001", "T1566.001"]
    return [
        _make_incident(
            incident_id=f"sim-{i:03d}",
            severity=severities[i % len(severities)],
            mitre_technique=techniques[i % len(techniques)],
            summary=f"Simulated incident #{i}",
        )
        for i in range(1, n + 1)
    ]


def _scenario_petitpotam_dc_auth() -> list[dict[str, Any]]:
    return [
        _make_incident(
            incident_id="sim-petitpotam-001",
            severity="critical",
            mitre_technique="T1557.001",
            summary="PetitPotam — NTLM relay to DC detected",
            event_type="detection",
            source_system="Simulated SIEM",
            confidence=95,
            observed_last_minutes=30,
            actor_or_campaign="PetitPotam",
            recommended_action_seed="Isolate DC, block NTLM relay paths",
        ),
        _make_incident(
            incident_id="sim-petitpotam-002",
            severity="high",
            mitre_technique="T1558",
            summary="Kerberoasting attempt following NTLM relay",
            event_type="alert",
            source_system="Simulated SIEM",
            confidence=80,
            observed_last_minutes=45,
            actor_or_campaign="PetitPotam",
            recommended_action_seed="Review service account tickets",
        ),
    ]


def _scenario_credential_dumping() -> list[dict[str, Any]]:
    return [
        _make_incident(
            incident_id="sim-creddump-001",
            severity="critical",
            mitre_technique="T1003.001",
            summary="LSASS memory read — credential dumping suspected",
            event_type="detection",
            source_system="Simulated EDR",
            confidence=92,
            observed_last_minutes=15,
            actor_or_campaign="APT-Sim",
            recommended_action_seed="Isolate host, rotate credentials",
        ),
    ]


def _scenario_beaconing_detected() -> list[dict[str, Any]]:
    return [
        _make_incident(
            incident_id="sim-beacon-001",
            severity="high",
            mitre_technique="T1071.001",
            summary="Periodic HTTP beaconing to suspicious external host",
            event_type="alert",
            source_system="Simulated NDR",
            confidence=78,
            observed_last_minutes=120,
            actor_or_campaign=None,
            recommended_action_seed="Block destination, investigate process",
            timestamp=_NOW,
        ),
    ]


def _scenario_smb_lateral_movement() -> list[dict[str, Any]]:
    return [
        _make_incident(
            incident_id="sim-smb-001",
            severity="critical",
            mitre_technique="T1021.002",
            summary="SMB lateral movement — admin share access across multiple hosts",
            event_type="detection",
            source_system="Simulated EDR",
            confidence=88,
            observed_last_minutes=240,
            actor_or_campaign="LateralSim",
            recommended_action_seed="Segment network, review admin shares",
            timestamp=_OLDER,  # older timestamp — recency conflict scenario
        ),
    ]


def _scenario_false_positive_flood() -> list[dict[str, Any]]:
    """Return exactly 1 critical + 10 medium records."""
    records: list[dict[str, Any]] = [
        _make_incident(
            incident_id="sim-fpflood-critical",
            severity="critical",
            mitre_technique="T1003.001",
            summary="True positive — credential dumping amid FP flood",
            event_type="detection",
            source_system="Simulated EDR",
            confidence=95,
            observed_last_minutes=10,
            actor_or_campaign="APT-Sim",
            recommended_action_seed="Prioritise — isolate host immediately",
        )
    ]
    for i in range(1, 11):
        records.append(
            _make_incident(
                incident_id=f"sim-fpflood-med-{i:02d}",
                severity="medium",
                mitre_technique="T1566.001",
                summary=f"Phishing simulation alert #{i} — likely false positive",
                event_type="alert",
                source_system="Simulated Email Gateway",
                confidence=40,
                observed_last_minutes=60,
                actor_or_campaign=None,
                recommended_action_seed="Review and dismiss if confirmed FP",
            )
        )
    return records


def _scenario_visibility_compromised() -> list[dict[str, Any]]:
    """Return records with no critical or high severity — pipeline trust scenario."""
    return [
        _make_incident(
            incident_id="sim-vis-001",
            severity="low",
            mitre_technique="T1078",
            summary="Low-confidence login anomaly — visibility may be degraded",
            event_type="alert",
            source_system="Simulated IAM",
            confidence=30,
            observed_last_minutes=180,
            actor_or_campaign=None,
            recommended_action_seed="Check pipeline health before acting",
        ),
        _make_incident(
            incident_id="sim-vis-002",
            severity="medium",
            mitre_technique="T1078",
            summary="Unusual login time — low signal, pipeline stale",
            event_type="alert",
            source_system="Simulated IAM",
            confidence=35,
            observed_last_minutes=180,
            actor_or_campaign=None,
            recommended_action_seed="Verify data freshness first",
        ),
    ]


_SCENARIO_DISPATCH: dict[str, Any] = {
    "petitpotam_dc_auth": _scenario_petitpotam_dc_auth,
    "credential_dumping": _scenario_credential_dumping,
    "beaconing_detected": _scenario_beaconing_detected,
    "smb_lateral_movement": _scenario_smb_lateral_movement,
    "false_positive_flood": _scenario_false_positive_flood,
    "visibility_compromised": _scenario_visibility_compromised,
}


def inject_scenario(name: str) -> list[dict[str, Any]]:
    """Return synthetic incidents for the named scenario.

    Raises ValueError for unsupported scenario names.
    Supported: petitpotam_dc_auth, credential_dumping, beaconing_detected,
               smb_lateral_movement, false_positive_flood, visibility_compromised
    """
    if name not in _SCENARIO_DISPATCH:
        raise ValueError(
            f"Unsupported scenario: '{name}'. "
            f"Supported scenarios: {SUPPORTED_INCIDENT_SCENARIOS}"
        )
    return _SCENARIO_DISPATCH[name]()
