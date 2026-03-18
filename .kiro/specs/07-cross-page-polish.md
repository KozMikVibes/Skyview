# Spec 07: Cross-Page Polish

## Purpose
Transform Skyview from six independent pages into a unified, production-grade platform with consistent UX, shared state, and system-wide observability cues.

## Status
In Progress

## User Story
As a SOC analyst, I want every page to feel like part of the same system — with consistent filters, trust signals, error states, and navigation — so I can move between views without losing context or second-guessing data freshness.

## Scope
All six pages:
- 1_Executive_Overview.py
- 2_Threat_Intelligence.py
- 3_Incidents_Response.py
- 4_MITRE_Coverage.py
- 5_Hunt_Operations.py
- 6_Automation_Health.py

---

## New Components

### app/components/global_filters.py
- `render_global_filters(keys: list[str]) -> dict`
- Renders sidebar filters relevant to the calling page
- Available filter keys: `source_system`, `time_range`, `severity`, `search`
- Persists state via `st.session_state`
- Includes a Reset button
- Returns a dict of active filter values

### app/components/freshness_banner.py
- `render_freshness_banner(jobs_df: pd.DataFrame) -> None`
- Derives system status from automation health data:
  - Any Failed jobs → RED: "Critical data pipelines failing"
  - Any Stale jobs → YELLOW: "Data partially stale"
  - All Healthy/Unknown → GREEN: "All systems operational"
- Renders a colored `st.info` / `st.warning` / `st.error` banner
- Called at the top of every page after the title

### app/components/state_views.py
- `render_empty_state(message: str) -> None`
- `render_error_state(message: str) -> None`
- `render_loading_state() -> None`
- Replaces all ad hoc `st.info`, `st.warning`, `st.error` empty/error patterns
- All pages must use these for empty and error states

### app/components/navigation_hints.py
- `render_upstream_dependency(label: str, page: str) -> None`
- `render_related_views(links: list[tuple[str, str]]) -> None`
- Renders small contextual links at the bottom of each page
- Used to link: Automation Health → all pages (upstream dependency)
- Used to link: MITRE Coverage ↔ Hunt Operations (related views)

---

## New Utilities

### app/utils/styling.py
- `status_color(status: str) -> str`
  - Maps: fresh/healthy → green, stale → yellow, failed → red, unknown → gray
- `apply_status_colors(df: pd.DataFrame, col: str) -> pd.io.formats.style.Styler`
  - Returns a styled DataFrame with color-coded status column
- `SEVERITY_COLORS: dict[str, str]`
  - Maps: critical → red, high → orange, medium → yellow, low → blue

### app/utils/source_mapper.py
- `CANONICAL_SOURCES: dict[str, str]`
  - Maps raw source strings to canonical display names
  - e.g. "opencti" → "OpenCTI", "xsoar" → "XSOAR", "edr" → "EDR"
- `normalize_source(raw: str) -> str`
  - Returns canonical name or the original if not found
- `all_known_sources() -> list[str]`
  - Returns sorted list of all canonical source names

### app/utils/debug.py
- `render_debug_panel(label: str, df: pd.DataFrame) -> None`
  - Renders a sidebar expander showing raw DataFrame when debug mode is on
- `is_debug_mode() -> bool`
  - Returns True if sidebar debug checkbox is checked
- Debug mode toggle rendered once in sidebar via `st.sidebar.checkbox`

---

## Page Refactoring

### All pages — structural changes
Each page must follow this layout order:
1. `st.title()`
2. Mock data caption (if applicable)
3. `render_freshness_banner(jobs_df)`
4. `render_global_filters(keys=[...])`
5. Load errors / `render_error_state()`
6. KPI metrics row
7. Main visualization
8. Supporting tables
9. Drilldown sections
10. `render_upstream_dependency()` / `render_related_views()`

### All pages — error/empty state changes
- Replace all bare `st.info("No X available.")` with `render_empty_state()`
- Replace all bare `st.warning("X failed.")` with `render_error_state()`

### All pages — caching
- All `@st.cache_data` calls must use `ttl=CACHE_TTL_SECONDS` from config
- No inline TTL literals

### Page 1 — Executive Overview
- Add freshness banner
- Add global filters: `time_range`, `severity`
- Add navigation hints: related views → pages 2, 3
- Add upstream dependency → page 6
- Wrap load_data in try/except with render_error_state

### Page 2 — Threat Intelligence
- Add freshness banner
- Add global filters: `source_system`, `time_range`, `search`
- Apply source normalization to `sources` column
- Add navigation hints: related views → pages 4, 5
- Add upstream dependency → page 6

### Page 3 — Incidents & Response
- Add freshness banner
- Add global filters: `severity`, `time_range`, `search`
- Apply severity color mapping to incident table
- Add navigation hints: related views → pages 4, 5
- Add upstream dependency → page 6
- Wrap load_incidents in try/except with render_error_state

### Page 4 — MITRE Coverage
- Add freshness banner
- Add global filters: `time_range`
- Apply status color mapping to coverage table
- Add navigation hints: related views → page 5
- Add upstream dependency → page 6

### Page 5 — Hunt Operations
- Add freshness banner
- Add global filters: `time_range`
- Apply status color mapping to hunt table
- Add navigation hints: related views → page 4
- Add upstream dependency → page 6

### Page 6 — Automation Health
- Add global filters: `source_system`
- Apply health status color mapping to job table
- Add navigation hints: this IS the upstream dependency page

---

## Shared Freshness Data Loading

### app/components/freshness_banner.py
- Loads automation jobs via a cached helper `_load_jobs_for_banner()`
- Uses `@st.cache_data(ttl=CACHE_TTL_SECONDS)` internally
- Does NOT re-trigger a full page reload — reads from cache if warm

---

## Testing

### tests/test_cross_page_consistency.py
Tests (import-level, no Streamlit runtime required):
- `test_all_pages_import_global_filters` — each page module imports from `app.components.global_filters`
- `test_all_pages_import_freshness_banner` — each page module imports from `app.components.freshness_banner`
- `test_all_pages_import_state_views` — each page module imports from `app.components.state_views`
- `test_state_views_render_functions_exist` — render_empty_state, render_error_state, render_loading_state all importable
- `test_styling_status_color_known_values` — status_color returns correct hex for known inputs
- `test_styling_status_color_unknown_fallback` — status_color returns gray for unknown input
- `test_source_mapper_normalize_known_sources` — normalize_source maps known raw values correctly
- `test_source_mapper_normalize_unknown_passthrough` — unknown source passes through unchanged
- `test_source_mapper_all_known_sources_sorted` — all_known_sources() returns sorted list

### tests/test_global_filters.py
- `test_render_global_filters_returns_dict` — returns a dict
- `test_render_global_filters_all_keys_present` — all requested keys present in result
- `test_render_global_filters_reset_clears_state` — reset sets all values to defaults

---

## Constraints
- Do NOT break existing data contracts
- Do NOT duplicate logic already in services
- Keep pages presentation-only
- Maintain modular architecture
- Do NOT add new pip dependencies
- Freshness banner must not cause a full data reload on every page

---

## Acceptance Criteria
- All 6 pages render the freshness banner
- All 6 pages render global filters
- No page uses bare `st.info` / `st.warning` for empty or error states
- All status/severity fields use consistent color mapping
- Navigation hints appear on all pages
- Debug mode shows raw DataFrames in sidebar
- All new utilities and components have unit tests
