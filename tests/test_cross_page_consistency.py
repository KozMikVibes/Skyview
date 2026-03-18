from __future__ import annotations

"""Cross-page consistency tests.

These tests operate at the import/source level — no Streamlit runtime required.
They verify that all pages import the required shared components and that the
shared utilities behave correctly.
"""

import ast
import importlib
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

PAGES_DIR = Path(__file__).parent.parent / "app" / "pages"
PAGE_FILES = sorted(PAGES_DIR.glob("*.py"))


def _imports_from(page_path: Path, module: str) -> bool:
    """Return True if *page_path* contains an import from *module*."""
    source = page_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == module:
            return True
    return False


# ---------------------------------------------------------------------------
# Import presence checks
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("page", PAGE_FILES, ids=lambda p: p.name)
def test_all_pages_import_global_filters(page: Path) -> None:
    assert _imports_from(page, "app.components.global_filters"), (
        f"{page.name} does not import from app.components.global_filters"
    )


@pytest.mark.parametrize("page", PAGE_FILES, ids=lambda p: p.name)
def test_all_pages_import_freshness_banner(page: Path) -> None:
    assert _imports_from(page, "app.components.freshness_banner"), (
        f"{page.name} does not import from app.components.freshness_banner"
    )


@pytest.mark.parametrize("page", PAGE_FILES, ids=lambda p: p.name)
def test_all_pages_import_state_views(page: Path) -> None:
    assert _imports_from(page, "app.components.state_views"), (
        f"{page.name} does not import from app.components.state_views"
    )


# ---------------------------------------------------------------------------
# state_views importability
# ---------------------------------------------------------------------------

def test_state_views_render_functions_exist() -> None:
    from app.components.state_views import (
        render_empty_state,
        render_error_state,
        render_loading_state,
    )
    assert callable(render_empty_state)
    assert callable(render_error_state)
    assert callable(render_loading_state)


# ---------------------------------------------------------------------------
# styling utility correctness
# ---------------------------------------------------------------------------

def test_styling_status_color_known_values() -> None:
    from app.utils.styling import status_color

    assert status_color("fresh") == "#2ecc71"
    assert status_color("stale") == "#f1c40f"
    assert status_color("failed") == "#e74c3c"
    assert status_color("healthy") == "#2ecc71"
    assert status_color("unknown") == "#95a5a6"
    assert status_color("detected") == "#2ecc71"
    assert status_color("blind spot") == "#e74c3c"


def test_styling_status_color_case_insensitive() -> None:
    from app.utils.styling import status_color

    assert status_color("FRESH") == status_color("fresh")
    assert status_color("Failed") == status_color("failed")


def test_styling_status_color_unknown_fallback() -> None:
    from app.utils.styling import status_color

    assert status_color("totally_unknown_value") == "#95a5a6"


def test_styling_apply_status_colors_empty_df() -> None:
    import pandas as pd
    from app.utils.styling import apply_status_colors

    df = pd.DataFrame()
    result = apply_status_colors(df, "status")
    # Should return a Styler without raising
    assert result is not None


def test_styling_apply_status_colors_missing_col() -> None:
    import pandas as pd
    from app.utils.styling import apply_status_colors

    df = pd.DataFrame({"other": ["a", "b"]})
    result = apply_status_colors(df, "status")
    assert result is not None


# ---------------------------------------------------------------------------
# source_mapper correctness
# ---------------------------------------------------------------------------

def test_source_mapper_normalize_known_sources() -> None:
    from app.utils.source_mapper import normalize_source

    assert normalize_source("opencti") == "OpenCTI"
    assert normalize_source("xsoar") == "XSOAR"
    assert normalize_source("Cortex XSOAR") == "XSOAR"
    assert normalize_source("threat feed") == "Threat Feed"
    assert normalize_source("derived analytics") == "Derived Analytics"


def test_source_mapper_normalize_unknown_passthrough() -> None:
    from app.utils.source_mapper import normalize_source

    assert normalize_source("SomeUnknownSystem") == "SomeUnknownSystem"


def test_source_mapper_all_known_sources_sorted() -> None:
    from app.utils.source_mapper import all_known_sources

    sources = all_known_sources()
    assert sources == sorted(sources)
    assert len(sources) > 0
    assert "OpenCTI" in sources
    assert "XSOAR" in sources
