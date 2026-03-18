from __future__ import annotations

import pandas as pd

# ---------------------------------------------------------------------------
# Color maps
# ---------------------------------------------------------------------------

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#e74c3c",
    "high": "#e67e22",
    "medium": "#f1c40f",
    "low": "#3498db",
}

_STATUS_COLOR_MAP: dict[str, str] = {
    # freshness
    "fresh": "#2ecc71",
    "stale": "#f1c40f",
    # health / coverage
    "healthy": "#2ecc71",
    "failed": "#e74c3c",
    "unknown": "#95a5a6",
    # coverage
    "detected": "#2ecc71",
    "hunted only": "#3498db",
    "intel only": "#f39c12",
    "blind spot": "#e74c3c",
}

_DEFAULT_COLOR = "#95a5a6"  # gray for anything unrecognised


def status_color(status: str) -> str:
    """Return a hex color for a given status string.

    Case-insensitive. Returns gray for unrecognised values.
    """
    return _STATUS_COLOR_MAP.get(str(status).strip().lower(), _DEFAULT_COLOR)


def apply_status_colors(df: pd.DataFrame, col: str) -> pd.io.formats.style.Styler:
    """Return a Styler with background colors applied to *col*.

    Safe on empty DataFrames and missing columns.
    """
    if df.empty or col not in df.columns:
        return df.style

    def _color_cell(val: object) -> str:
        color = status_color(str(val))
        return f"background-color: {color}; color: #fff; font-weight: bold;"

    # pandas ≥ 2.1 renamed applymap → map on Styler; fall back for older versions.
    styler = df.style
    try:
        return styler.map(_color_cell, subset=[col])
    except AttributeError:
        return styler.applymap(_color_cell, subset=[col])
