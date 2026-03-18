from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd

from app.utils.formatting import ensure_columns, safe_frame


INDICATOR_COLUMNS = [
    "id",
    "name",
    "description",
    "pattern",
    "confidence",
    "x_opencti_score",
    "created_at",
    "updated_at",
    "observable_value",
    "indicator_types",
    "sources",
    "threat_actors",
    "campaigns",
    "reports",
    "mitre_techniques",
]


def normalize_indicators(records: list[dict[str, Any]]) -> pd.DataFrame:
    df = safe_frame(records)
    return ensure_columns(df, INDICATOR_COLUMNS)


def _count_exploded(df: pd.DataFrame, column: str, count_name: str) -> pd.DataFrame:
    if df.empty or column not in df.columns:
        return pd.DataFrame(columns=[column, count_name])

    values = []
    for item in df[column].dropna():
        if isinstance(item, list):
            values.extend(item)
        else:
            values.append(item)

    if not values:
        return pd.DataFrame(columns=[column, count_name])

    counts = Counter(values)
    return pd.DataFrame([{column: k, count_name: v} for k, v in counts.items()]).sort_values(
        count_name, ascending=False
    )


def top_actors(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    return _count_exploded(df, "threat_actors", "count").head(n)


def top_campaigns(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    return _count_exploded(df, "campaigns", "count").head(n)


def top_techniques_from_indicators(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    return _count_exploded(df, "mitre_techniques", "count").head(n)


def source_counts(df: pd.DataFrame) -> pd.DataFrame:
    return _count_exploded(df, "sources", "count")


def latest_reports(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["report", "indicator_count"])

    report_counter = Counter()
    for reports in df["reports"].dropna():
        if isinstance(reports, list):
            report_counter.update(reports)
        else:
            report_counter.update([reports])

    return pd.DataFrame(
        [{"report": report, "indicator_count": count} for report, count in report_counter.items()]
    ).sort_values("indicator_count", ascending=False).head(n)
