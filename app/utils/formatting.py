from __future__ import annotations

from typing import Any

import pandas as pd


def safe_frame(records: list[dict[str, Any]]) -> pd.DataFrame:
    if not records:
        return pd.DataFrame()
    return pd.DataFrame(records)


def ensure_columns(df: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    for column in columns:
        if column not in df.columns:
            df[column] = None
    return df


def safe_select(df: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    """Return only the columns that exist in df, preserving order."""
    return df[[c for c in cols if c in df.columns]]
