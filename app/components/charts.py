from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from app.components.state_views import render_empty_state


def render_chart(df: pd.DataFrame, x: str, y: str, title: str, **kwargs) -> None:
    """Render a bar chart or an empty state if df is empty.

    Accepts the same keyword arguments as bar_chart (e.g. color_map).
    """
    fig = bar_chart(df, x, y, title, **kwargs)
    if fig:
        st.plotly_chart(fig, use_container_width=True)
    else:
        render_empty_state(f"No data available for '{title}'.")


def bar_chart(df: pd.DataFrame, x: str, y: str, title: str, color_map: dict | None = None):
    if df.empty:
        return None
    fig = px.bar(df, x=x, y=y, title=title)
    if color_map and x in df.columns:
        fig.update_traces(
            marker_color=[color_map.get(str(v), "#888") for v in df[x]]
        )
    return fig


def coverage_heatmap(df: pd.DataFrame, title: str = "ATT&CK Coverage Heatmap"):
    """Render a tactic × technique heatmap coloured by coverage status score.

    Expects columns: technique_id, tactic, coverage_status, status_score.
    Returns a Plotly Figure or None if df is empty.
    """
    if df.empty:
        return None

    tactics = sorted(df["tactic"].unique())
    techniques = df.sort_values(["tactic", "technique_id"])["technique_id"].unique().tolist()

    # Build a pivot: rows=technique_id, cols=tactic, values=status_score
    pivot = (
        df.pivot_table(
            index="technique_id",
            columns="tactic",
            values="status_score",
            aggfunc="max",
        )
        .reindex(index=techniques, columns=tactics)
        .fillna(-1)  # -1 = not applicable for this tactic
    )

    # Colour scale: sharp breaks between N/A (grey), Blind Spot (red),
    # Intel Only (orange), Hunted Only (blue), Detected (green).
    # Duplicate stops at boundaries prevent Plotly from interpolating across categories.
    colorscale = [
        [0.000, "#cccccc"],  # -1 → N/A
        [0.249, "#cccccc"],
        [0.250, "#e74c3c"],  #  0 → Blind Spot
        [0.499, "#e74c3c"],
        [0.500, "#f39c12"],  #  1 → Intel Only
        [0.749, "#f39c12"],
        [0.750, "#3498db"],  #  2 → Hunted Only
        [0.999, "#3498db"],
        [1.000, "#2ecc71"],  #  3 → Detected
    ]

    # Normalise -1..3 to 0..1 for the colour scale
    z_norm = (pivot.values + 1) / 4

    hover = []
    for tid in techniques:
        row_hover = []
        for tac in tactics:
            score = pivot.loc[tid, tac] if tac in pivot.columns else -1
            label = {3: "Detected", 2: "Hunted Only", 1: "Intel Only", 0: "Blind Spot"}.get(
                int(score), "N/A"
            )
            row_hover.append(f"{tid} / {tac}: {label}")
        hover.append(row_hover)

    fig = go.Figure(
        go.Heatmap(
            z=z_norm,
            x=tactics,
            y=techniques,
            colorscale=colorscale,
            showscale=False,
            hovertext=hover,
            hovertemplate="%{hovertext}<extra></extra>",
            xgap=2,
            ygap=2,
        )
    )
    fig.update_layout(
        title=title,
        xaxis=dict(side="top", tickangle=-30),
        yaxis=dict(autorange="reversed"),
        margin=dict(l=120, r=20, t=80, b=20),
        height=max(300, len(techniques) * 28 + 100),
    )
    return fig
