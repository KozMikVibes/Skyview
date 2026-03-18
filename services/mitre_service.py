from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd

from services.hunt_service import RECOMMENDED_COLUMNS  # canonical definition lives in hunt_service

COVERAGE_COLUMNS = [
    "technique_id",
    "technique_name",
    "tactic",
    "intel_count",
    "incident_count",
    "hunt_count",
    "detection_count",
    "coverage_status",
]

COVERAGE_STATUS_ORDER: list[str] = ["Detected", "Hunted Only", "Intel Only", "Blind Spot"]

COVERAGE_STATUS_COLORS: dict[str, str] = {
    "Detected":    "#2ecc71",
    "Hunted Only": "#3498db",
    "Intel Only":  "#f39c12",
    "Blind Spot":  "#e74c3c",
}

# Static tactic mapping for known ATT&CK technique IDs.
# Primary tactic only — sufficient for heatmap grouping until a live ATT&CK
# taxonomy source is integrated.
_TECHNIQUE_TACTIC: dict[str, str] = {
    "T1059":     "Execution",
    "T1059.001": "Execution",
    "T1059.002": "Execution",
    "T1059.003": "Execution",
    "T1059.004": "Execution",
    "T1059.005": "Execution",
    "T1059.006": "Execution",
    "T1059.007": "Execution",
    "T1071":     "Command and Control",
    "T1071.001": "Command and Control",
    "T1071.002": "Command and Control",
    "T1071.003": "Command and Control",
    "T1071.004": "Command and Control",
    "T1105":     "Command and Control",
    "T1566":     "Initial Access",
    "T1566.001": "Initial Access",
    "T1566.002": "Initial Access",
    "T1566.003": "Initial Access",
    "T1078":     "Defense Evasion",
    "T1003":     "Credential Access",
    "T1003.001": "Credential Access",
    "T1003.002": "Credential Access",
    "T1055":     "Defense Evasion",
    "T1055.001": "Defense Evasion",
    "T1027":     "Defense Evasion",
    "T1036":     "Defense Evasion",
    "T1053":     "Execution",
    "T1053.005": "Execution",
    "T1082":     "Discovery",
    "T1083":     "Discovery",
    "T1087":     "Discovery",
    "T1098":     "Persistence",
    "T1110":     "Credential Access",
    "T1190":     "Initial Access",
    "T1204":     "Execution",
    "T1204.001": "Execution",
    "T1204.002": "Execution",
    "T1218":     "Defense Evasion",
    "T1486":     "Impact",
    "T1490":     "Impact",
    "T1547":     "Persistence",
    "T1547.001": "Persistence",
    "T1548":     "Privilege Escalation",
    "T1562":     "Defense Evasion",
    "T1562.001": "Defense Evasion",
    "T1569":     "Execution",
    "T1569.002": "Execution",
}

# Numeric score used to order coverage_status in the heatmap colour scale.
_STATUS_SCORE: dict[str, int] = {
    "Detected":    3,
    "Hunted Only": 2,
    "Intel Only":  1,
    "Blind Spot":  0,
}


def _resolve_tactic(technique_id: str) -> str:
    """Return the primary tactic for a technique ID, or 'Unknown'."""
    return _TECHNIQUE_TACTIC.get(technique_id, "Unknown")


def derive_coverage_status(row: pd.Series) -> str:
    """Derive coverage_status from count columns per the data contract."""
    detection_count = int(row.get("detection_count") or 0)
    hunt_count = int(row.get("hunt_count") or 0)
    intel_count = int(row.get("intel_count") or 0)

    if detection_count > 0:
        return "Detected"
    if hunt_count > 0:
        return "Hunted Only"
    if intel_count > 0:
        return "Intel Only"
    return "Blind Spot"


def build_coverage_table(
    indicators_df: pd.DataFrame,
    incidents_df: pd.DataFrame,
    hunts_df: pd.DataFrame,
    detections: list[dict[str, Any]],
) -> pd.DataFrame:
    """Aggregate per-technique counts from all data sources and derive coverage_status.

    Returns a DataFrame conforming to the MITRE Coverage contract.
    """
    intel_counts: Counter = Counter()
    incident_counts: Counter = Counter()
    hunt_counts: Counter = Counter()
    detection_counts: Counter = Counter()

    if not indicators_df.empty and "mitre_techniques" in indicators_df.columns:
        for techniques in indicators_df["mitre_techniques"].dropna():
            if isinstance(techniques, list):
                intel_counts.update(techniques)
            elif isinstance(techniques, str) and techniques:
                intel_counts.update([techniques])

    if not incidents_df.empty and "mitre_techniques" in incidents_df.columns:
        for techniques in incidents_df["mitre_techniques"].dropna():
            if isinstance(techniques, list):
                incident_counts.update(techniques)
            elif isinstance(techniques, str) and techniques:
                incident_counts.update([techniques])

    if not hunts_df.empty and "technique_id" in hunts_df.columns:
        for tid in hunts_df["technique_id"].dropna().astype(str):
            if tid:
                hunt_counts.update([tid])

    for det in detections:
        tid = det.get("technique_id", "")
        if tid:
            detection_counts.update([tid])

    all_techniques = (
        set(intel_counts)
        | set(incident_counts)
        | set(hunt_counts)
        | set(detection_counts)
    )

    if not all_techniques:
        return pd.DataFrame(columns=COVERAGE_COLUMNS)

    rows = []
    for tid in sorted(all_techniques):
        rows.append(
            {
                "technique_id": tid,
                "technique_name": None,
                "tactic": None,
                "intel_count": intel_counts.get(tid, 0),
                "incident_count": incident_counts.get(tid, 0),
                "hunt_count": hunt_counts.get(tid, 0),
                "detection_count": detection_counts.get(tid, 0),
            }
        )

    df = pd.DataFrame(rows)
    df["coverage_status"] = df.apply(derive_coverage_status, axis=1)
    df["tactic"] = df["technique_id"].apply(_resolve_tactic)
    return df[COVERAGE_COLUMNS]


def coverage_summary(df: pd.DataFrame) -> dict[str, int]:
    """Return counts per coverage_status for KPI display."""
    if df.empty or "coverage_status" not in df.columns:
        return {
            "Detected": 0,
            "Hunted Only": 0,
            "Intel Only": 0,
            "Blind Spot": 0,
            "total": 0,
        }
    counts = df["coverage_status"].value_counts().to_dict()
    return {
        "Detected": counts.get("Detected", 0),
        "Hunted Only": counts.get("Hunted Only", 0),
        "Intel Only": counts.get("Intel Only", 0),
        "Blind Spot": counts.get("Blind Spot", 0),
        "total": len(df),
    }


def blind_spots(df: pd.DataFrame) -> pd.DataFrame:
    """Return only Blind Spot techniques (all counts zero), sorted by technique_id."""
    if df.empty or "coverage_status" not in df.columns:
        return pd.DataFrame(columns=COVERAGE_COLUMNS)
    return (
        df[df["coverage_status"] == "Blind Spot"]
        .sort_values("technique_id")
        .reset_index(drop=True)
    )


def top_uncovered_techniques(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """Return techniques with no detection, ranked by combined intel+incident signal.

    The returned DataFrame includes a 'signal' column (intel_count + incident_count)
    for use as a chart axis. It is a derived display value, not a contract field.
    """
    if df.empty or "coverage_status" not in df.columns:
        return pd.DataFrame(columns=COVERAGE_COLUMNS)
    uncovered = df[df["coverage_status"] != "Detected"].copy()
    uncovered["signal"] = uncovered["intel_count"] + uncovered["incident_count"]
    return (
        uncovered.sort_values("signal", ascending=False)
        .head(n)
        .reset_index(drop=True)
    )


def candidates_from_coverage(
    coverage_df: pd.DataFrame,
    hunts_df: pd.DataFrame,
) -> pd.DataFrame:
    """Derive recommended hunt candidates from the MITRE coverage table.

    Produces a DataFrame conforming to RECOMMENDED_COLUMNS:
      technique_id, intel_count, incident_count, avg_confidence, already_hunted

    Rules:
    - Excludes techniques already at "Detected" status (no hunt value).
    - already_hunted = True if technique_id appears in hunts_df["technique_id"].
    - avg_confidence is set to 0.0 — no confidence source in the coverage table yet.
      This is an honest empty value; callers may enrich it from intel sources later.
    """
    if coverage_df.empty or "coverage_status" not in coverage_df.columns:
        return pd.DataFrame(columns=RECOMMENDED_COLUMNS)

    candidates = coverage_df[coverage_df["coverage_status"] != "Detected"].copy()
    if candidates.empty:
        return pd.DataFrame(columns=RECOMMENDED_COLUMNS)

    hunted_techniques: set[str] = set()
    if not hunts_df.empty and "technique_id" in hunts_df.columns:
        hunted_techniques = set(hunts_df["technique_id"].dropna().astype(str))

    candidates = candidates[["technique_id", "intel_count", "incident_count"]].copy()
    candidates["avg_confidence"] = 0.0
    candidates["already_hunted"] = candidates["technique_id"].isin(hunted_techniques)

    return candidates[RECOMMENDED_COLUMNS].reset_index(drop=True)


def coverage_heatmap_data(df: pd.DataFrame) -> pd.DataFrame:
    """Return a tactic x technique DataFrame suitable for a heatmap.

    Columns: technique_id, tactic, coverage_status, status_score
    Rows are sorted by tactic then technique_id for stable rendering.
    status_score encodes coverage_status numerically:
      Detected=3, Hunted Only=2, Intel Only=1, Blind Spot=0
    """
    if df.empty or "coverage_status" not in df.columns:
        return pd.DataFrame(columns=["technique_id", "tactic", "coverage_status", "status_score"])

    out = df[["technique_id", "tactic", "coverage_status"]].copy()
    out["status_score"] = out["coverage_status"].map(_STATUS_SCORE).fillna(0).astype(int)
    return out.sort_values(["tactic", "technique_id"]).reset_index(drop=True)
