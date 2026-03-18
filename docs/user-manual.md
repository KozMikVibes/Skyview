# Skyview — Principles of Operations and User Manual

**Version:** 1.0  
**Audience:** SOC Analysts · Threat Hunters · Detection Engineers · SOC Leadership · Security Engineering

---

## Part I — Principles of Operations

### 1.1 Purpose

Skyview is an internal security operations application that provides a unified, read-only view of threat intelligence, incident response activity, MITRE ATT&CK coverage, hunt operations, and automation pipeline health. It is designed to help every level of the SOC answer operational questions quickly and consistently, without switching between multiple tools.

### 1.2 Core Principles

**Operational clarity over visual novelty.**  
Every element on every page exists to answer a specific operational question. Charts are used for prioritization and summary, not decoration. Tables are used for detailed records. If a metric is unavailable, the dashboard says so explicitly rather than showing a zero or a guess.

**Trustworthy numbers or nothing.**  
The dashboard will never fabricate data. If a data source is unavailable, the affected page shows an explicit error or empty state. If data is stale, the system trust banner at the top of every page will say so. If mock data is active, a warning caption appears on every page.

**Read-only by design.**  
The dashboard does not write back to OpenCTI or XSOAR. No action taken in the dashboard modifies live data. This is a deliberate security boundary. Response actions are recorded as mock log entries only.

**Simulation is always labelled.**  
When Simulation Mode is active, a blue banner appears at the top of every page stating that data shown is synthetic and not from live sources. Simulated data and live data are never mixed silently.

**Explicit failure over silent failure.**  
If a pipeline fails, the system trust banner turns red. If a data load fails, an error message appears in the affected section. The dashboard never hides a problem behind an empty table.

**Additive modes, not destructive ones.**  
Command Mode and Simulation Mode are additive overlays. Enabling or disabling either mode never corrupts live data, session state, or filter settings belonging to other components.

### 1.3 Data Sources

| Source | What it provides | Integration |
|---|---|---|
| OpenCTI | Threat indicators, actors, campaigns, reports | GraphQL API |
| Cortex XSOAR | Incidents, alert metadata, MTTD/MTTR | REST API |
| Mock data | Offline development fallback | Environment flag |

All data from external sources is normalized into internal schemas before any page renders it. Raw API responses are never displayed directly.

### 1.4 Trust Signal System

A system trust banner appears at the top of every page before any page content. It reflects the current health of all automation pipelines.

| Banner color | Meaning |
|---|---|
| 🟢 Green | All pipelines healthy and fresh |
| 🟡 Yellow | At least one pipeline is stale — some data may be outdated |
| 🔴 Red | At least one pipeline has failed — some data may be unreliable |

When the banner is yellow or red, treat the affected data with caution. Check the Automation Health page for details before acting on metrics that depend on the degraded source.

### 1.5 Severity Levels

Severity terms are used consistently across all pages.

| Level | Meaning |
|---|---|
| critical | Immediate action required — active threat with high confidence |
| high | Urgent — significant risk, investigate within the shift |
| medium | Notable — investigate when capacity allows |
| low | Informational — review in routine triage |

### 1.6 Coverage Status (MITRE)

| Status | Meaning |
|---|---|
| Detected | At least one detection rule covers this technique |
| Hunted Only | A hunt has been run but no detection exists |
| Intel Only | Intelligence references this technique but no hunt or detection exists |
| Blind Spot | No intelligence, hunt, or detection — complete gap |

### 1.7 What the Dashboard Does Not Do

- It does not create or modify incidents in XSOAR.
- It does not push indicators to OpenCTI.
- It does not manage user accounts or access control.
- It does not store historical data beyond the current session cache.
- It does not send alerts or notifications.

---

## Part II — User Manual by Role

---

## Role: SOC Analyst

### Your pages

- Executive Overview (primary)
- Incidents & Response (primary)
- Threat Intelligence (secondary)

### Starting your shift

1. Open the dashboard. The first page you see is the Executive Overview.
2. Check the system trust banner at the top. If it is red or yellow, note which pipelines are affected before reading any metrics.
3. Review the five KPI cards: Open Incidents, High/Critical count, New Indicators, Avg MTTR (closed), Avg MTTD.
4. If High/Critical is elevated, navigate to Incidents & Response immediately.

### Using the Incidents & Response page

The incident table is sorted critical-first, then by most recent. This means the most urgent items are always at the top — you do not need to sort manually.

**Filters (sidebar):**
- Severity — filter to specific severity levels. Leave blank to see all.
- Time Range — narrow to recent windows (1h, 6h, 24h, 7d).
- Search — filter by incident name or keyword.
- Reset Filters — returns all filters to defaults.

**KPI row:**
- Open Incidents — count of non-closed incidents in the current filter window.
- High / Critical — count of high and critical severity incidents.
- Avg MTTR (closed) — average resolution time over closed incidents only. Open incidents are excluded because they have no resolution time yet.
- Avg MTTD — average detection time across all incidents.

**Reading the incident table:**
- Rows are color-coded by severity. Critical rows are highlighted most strongly.
- The `created` and `closed` columns show dates in YYYY-MM-DD HH:MM format.
- The `mitre_techniques` column lists ATT&CK technique IDs associated with the incident.
- If a column shows `—` or is blank, that field was not populated in the source system.

**When data is unavailable:**
- If the table is empty and no filter is active, check the trust banner. A red banner means the XSOAR pipeline has failed.
- An explicit error message will appear above the table if the data load failed.

### Using the Threat Intelligence page

Use this page to understand what threat actors and campaigns are active and what techniques they are using.

**Indicators table** — shows normalized threat indicators from OpenCTI. Use the Search filter to find a specific indicator by name or observable value.

**Actor View** — bar chart of the most frequently referenced threat actors across all indicators.

**Campaign View** — bar chart of active campaigns.

**Source Counts** — shows which intelligence sources are contributing the most indicators. If a source you expect to see is missing, check the Automation Health page.

**Latest Reports** — the most recently created intelligence reports.

### Navigating between pages

Each page has a "Related views" link at the bottom pointing to the most relevant next page. Use these to follow a thread — for example, from an incident to the MITRE technique it maps to, then to the hunt queue for that technique.

---

## Role: SOC Leadership

### Your pages

- Executive Overview (primary)
- Incidents & Response (secondary)
- MITRE Coverage (secondary)

### Reading the Executive Overview

The Executive Overview is designed for a 30-second situational assessment.

**Five KPI cards:**

| Metric | What it tells you |
|---|---|
| Open Incidents | Current incident load |
| High / Critical | Urgency signal — how many incidents need immediate attention |
| New Indicators | Volume of fresh threat intelligence |
| Avg MTTR (closed) | How quickly the team is resolving incidents |
| Avg MTTD | How quickly threats are being detected |

MTTR is calculated only over closed incidents. If the number looks unusually low, check whether the time range filter is set to a short window that excludes older closed incidents.

**Top Techniques chart** — shows which MITRE ATT&CK techniques appear most frequently across incidents and indicators. A technique appearing repeatedly is a signal that detection coverage for it should be reviewed.

**Top Actors chart** — shows which threat actors are most active in current intelligence. Cross-reference with the MITRE Coverage page to understand whether those actors' known techniques are covered.

**Interpreting trends:**
- Rising open incident count with stable MTTD suggests detection is working but response capacity is constrained.
- Rising MTTD suggests detection gaps — review the MITRE Coverage page.
- Rising MTTR suggests response process friction — review the Incidents & Response page for bottlenecks.

### Using the MITRE Coverage page

This page answers: where are our detection gaps?

**KPI row:**
- Total Techniques — number of ATT&CK techniques with any signal.
- Detected — techniques with at least one detection rule.
- Hunted Only — techniques investigated by a hunt but not yet automated.
- Intel Only — techniques referenced in intelligence but not yet hunted or detected.
- Blind Spots — techniques with no coverage at all.

**Coverage Distribution chart** — shows the proportion of techniques in each coverage state. A large Blind Spot bar is a risk signal.

**Top Uncovered Techniques** — techniques ranked by combined intel and incident signal that have no detection coverage. These are the highest-priority gaps.

**ATT&CK Coverage Heatmap** — shows coverage across tactics and techniques. Dark cells indicate blind spots. Use this to identify which attack phases are least covered.

**Coverage Table** — full sortable table. Filter by coverage status to focus on a specific category. Blind Spot rows are the most actionable for detection engineering prioritization.

**Top Hunt Candidates** — techniques recommended for hunting based on intel and incident signal, ranked by priority score. Use this to direct the hunt team's next sprint.

---

## Role: Threat Hunter

### Your pages

- Hunt Operations (primary)
- MITRE Coverage (primary)
- Threat Intelligence (secondary)

### Using the Hunt Operations page

This page manages the hunt queue and surfaces recommendations.

**KPI row:**
- Total Hunts — all hunts in the system.
- Planned — hunts queued but not yet started.
- Active — hunts currently in progress.
- Completed — finished hunts.
- Detection Rate — percentage of completed hunts that resulted in a new detection.

**Recommended Hunts table** — techniques without detection coverage, ranked by a priority score derived from intel count and incident count. Higher scores mean more evidence that the technique is being used against your environment. Start here when planning the next hunt.

The `already_hunted` column indicates whether a hunt has been run for this technique before. A technique that is already hunted but still has no detection is a candidate for converting the hunt findings into a detection rule.

**Active Hunt Queue** — hunts currently in progress. Use this to track ownership and avoid duplicate work.

**Completed Hunts** — finished hunts with outcome, findings count, and whether a detection was created. Review this to understand the team's historical hit rate and to identify hunts that should be converted to detections.

### Using the MITRE Coverage page as a hunter

The Coverage Table filtered to "Intel Only" shows techniques where intelligence exists but no hunt has been run. These are your cold leads — techniques that adversaries are known to use but that your team has not yet investigated.

The Coverage Table filtered to "Blind Spot" shows techniques with no signal at all. These may be worth investigating if they appear in threat actor profiles relevant to your sector.

Cross-reference the Top Uncovered Techniques chart with the Threat Intelligence page's Actor View to identify which uncovered techniques are associated with active threat actors targeting your environment.

---

## Role: Detection Engineer

### Your pages

- MITRE Coverage (primary)
- Hunt Operations (primary)
- Automation Health (secondary)

### Using the MITRE Coverage page for detection work

**Blind Spots** section at the bottom of the page lists every technique with zero coverage. These are your highest-priority detection gaps. The columns show intel_count and incident_count — a technique with both non-zero is a confirmed gap where adversaries are active and you have no visibility.

**Hunted Only** techniques in the Coverage Table are the most actionable: a hunt has already been run, findings exist, and the next step is converting those findings into a detection rule. Filter the Coverage Table to "Hunted Only" and sort by incident_count descending to find the highest-value conversion candidates.

**Coverage Distribution chart** — use this to track progress over time. The goal is to move techniques from Blind Spot → Intel Only → Hunted Only → Detected.

### Using the Automation Health page

Detection rules depend on data pipelines. If a pipeline is stale or failed, detections that rely on it will miss events.

**KPI row:**
- Healthy / Stale / Failed / Unknown — counts of jobs in each health state.
- Last Global Sync — the most recent successful job run across all sources. If this is more than an hour ago, investigate.

**Job Health Overview table** — all jobs sorted by health category. Failed jobs appear first. The `health_category` column is color-coded: Failed is red, Stale is yellow, Healthy is green.

**Failed Jobs section** — jobs that have errored, sorted by oldest failure first (longest-failing first). The `errors` column shows the error message from the last run. Common causes: API key expiry, upstream system unavailability, network timeout.

**Stale Feeds section** — jobs that ran successfully but have not run recently enough relative to their configured freshness threshold. A stale feed means data is aging out. If a detection depends on this feed, it may be operating on outdated data.

**Source System Summary** — one row per source system showing the aggregate health of all jobs for that source. Use this to quickly identify whether an entire source (e.g., all XSOAR jobs) is degraded.

---

## Role: Security Engineering / Platform

### Your pages

- All pages
- Automation Health (primary operational responsibility)
- Debug Mode (available on all pages)

### Automation Health operations

The Automation Health page is your primary operational responsibility. When the system trust banner is red or yellow, this is the first page to check.

**Diagnosing a Failed job:**
1. Go to Automation Health.
2. Check the Failed Jobs section. Note the `job_name`, `source_system`, and `errors` column.
3. Common error patterns:
   - "Authentication failure — API key rejected" → rotate the API key in `.env` and restart.
   - "Connection timeout" → check network connectivity to the source system.
   - "Upstream feed returned HTTP 503" → upstream system is unavailable; wait and retry.
4. After fixing the root cause, the job will re-run on the next cache refresh cycle (default: 15 minutes).

**Diagnosing a Stale feed:**
1. Check the Stale Feeds section. Note the `last_run` and `freshness_threshold_minutes` columns.
2. If `last_run` is far in the past, the job scheduler may have stopped. Check the process running the dashboard.
3. If `freshness_threshold_minutes` is very low, the threshold may need to be adjusted in the job configuration.

### Debug Mode

Debug Mode is available on every page via the "Debug Mode" checkbox in the sidebar. When enabled:
- Raw DataFrames are shown in sidebar expanders for each data section.
- Row and column counts are displayed.
- This is for engineering investigation only — do not leave Debug Mode enabled in a shared session.

Debug Mode does not expose credentials, API keys, or raw external payloads. It shows normalized data only.

### Environment configuration

All configuration is loaded from environment variables via `.env`. Key variables:

| Variable | Purpose | Default |
|---|---|---|
| `USE_MOCK_DATA` | Use synthetic data instead of live APIs | `true` |
| `OPENCTI_BASE_URL` | OpenCTI instance URL | (empty) |
| `OPENCTI_TOKEN` | OpenCTI API token | (empty) |
| `XSOAR_BASE_URL` | XSOAR instance URL | (empty) |
| `XSOAR_API_KEY` | XSOAR API key | (empty) |
| `CACHE_TTL_SECONDS` | How long data is cached before re-fetching | `900` (15 min) |
| `VERIFY_SSL` | Enforce TLS certificate verification | `true` |
| `REQUEST_TIMEOUT` | Outbound API call timeout in seconds | `30` |
| `APP_ENV` | Environment label (`dev`, `prod`) | `dev` |

Never commit `.env` to version control. Rotate API tokens regularly. Keep `VERIFY_SSL=true` in all non-development environments.

### Simulation Mode (engineering use)

Simulation Mode is available when Debug Mode is active or when SOC Command Mode is enabled. It is accessed via the "🧪 Simulation Controls" expander in the sidebar.

Simulation Mode injects synthetic data into the dashboard render path. It does not modify any live data, session state keys, or integration caches. When active, a blue banner appears on every page stating that data is synthetic.

**Use cases:**
- Validating that priority scoring logic ranks critical items above medium items.
- Testing that the trust banner correctly reflects pipeline failure states.
- Verifying that noise suppression hides low/medium severity items.
- Demonstrating dashboard behavior to stakeholders without live data.

**Available scenarios:**

| Scenario | What it injects |
|---|---|
| scenario_a_critical_normal | 1 critical incident (PetitPotam NTLM relay), all pipelines healthy |
| scenario_b_critical_pipeline_failure | 1 critical incident (credential dumping), XSOAR sync failed + threat feed error |
| scenario_c_signal_overload | 50 mixed-severity incidents, all pipelines healthy |
| scenario_d_false_positive_flood | 1 critical + 10 medium incidents (FP flood), all pipelines healthy |
| scenario_e_visibility_compromised | Low-signal incidents only, multiple failed/stale pipelines |
| scenario_f_recency_conflict | Older critical + newer high incident (recency ordering test) |

**Controls:**
- Enable Simulation Mode toggle — activates synthetic data overlay.
- Active Scenario — selects which scenario to inject.
- Incident Count — number of incidents to inject (used by scenario_c).
- Inject Pipeline Failures — enables pipeline failure injection alongside incident injection.
- Reset Simulation — clears all simulation state and returns to defaults.

**Evaluation results** — after running a scenario, the Scenario Results panel shows whether the dashboard passed or failed three checks: priority ordering (highest-scored item is first), noise suppression (no low/medium items visible), and pipeline visibility (at least one failed or stale job is surfaced).

---

## Part III — Common Workflows

### Workflow: Morning shift handover

1. Open Executive Overview. Check the trust banner.
2. Note Open Incidents and High/Critical counts.
3. Navigate to Incidents & Response. Review the top 5 rows of the incident table (critical-first sort).
4. Note any incidents with no owner assigned.
5. Check Avg MTTD — if it has increased since yesterday, flag for the detection engineering team.
6. If the trust banner is yellow or red, open Automation Health and identify the affected pipeline before relying on any metrics.

### Workflow: Investigating a new threat actor

1. Open Threat Intelligence. Use the Search filter to find indicators associated with the actor name.
2. Note which MITRE techniques are referenced in those indicators.
3. Navigate to MITRE Coverage. Filter the Coverage Table to those technique IDs.
4. Identify which techniques are Blind Spots or Intel Only.
5. Navigate to Hunt Operations. Check whether any of those techniques appear in the Recommended Hunts table.
6. If a technique has high intel_count and no hunt, add it to the hunt queue.

### Workflow: Prioritizing detection work

1. Open MITRE Coverage. Note the Blind Spot count in the KPI row.
2. Review the Top Uncovered Techniques chart — these are ranked by combined signal.
3. Filter the Coverage Table to "Hunted Only" — these are the fastest wins (hunt findings already exist).
4. Cross-reference with Hunt Operations → Completed Hunts to find hunts with findings_count > 0 and detection_created = False.
5. Those hunts are ready to be converted to detection rules.

### Workflow: Responding to a red trust banner

1. Note which page you are on and what data may be affected.
2. Navigate to Automation Health.
3. Check the Failed Jobs section first — failed jobs are the most urgent.
4. Read the `errors` column for the root cause.
5. If the error is an authentication failure, rotate the relevant API key in `.env`.
6. If the error is a connectivity issue, verify network access to the source system.
7. After remediation, wait for the next cache refresh cycle (up to 15 minutes) or restart the application to force a refresh.
8. Confirm the trust banner returns to green before relying on metrics from the affected source.

### Workflow: Running a stress test (engineering)

1. Enable Debug Mode in the sidebar.
2. Open the "🧪 Simulation Controls" expander.
3. Enable Simulation Mode.
4. Select a scenario from the Active Scenario dropdown.
5. Navigate through the dashboard pages — the blue simulation banner confirms synthetic data is active.
6. Return to the page where the Scenario Results panel is visible.
7. Review the PASS/FAIL status for each check.
8. When finished, click Reset Simulation to clear all synthetic state.
9. Disable Simulation Mode. The blue banner disappears and live data resumes.

---

## Part IV — Reference

### Page summary

| Page | Primary question answered | Key data sources |
|---|---|---|
| Executive Overview | What is the current security posture? | OpenCTI, XSOAR |
| Threat Intelligence | What threats are active and who is behind them? | OpenCTI |
| Incidents & Response | What incidents are open and how fast are we responding? | XSOAR |
| MITRE Coverage | Where are our detection gaps? | OpenCTI, XSOAR, hunts, detections |
| Hunt Operations | What should we hunt next and what have we found? | Hunt tracker, MITRE coverage |
| Automation Health | Are our data pipelines working? | Job telemetry |

### Filter reference

| Filter | Available on | Effect |
|---|---|---|
| Time Range | All pages | Narrows data to the selected lookback window (1h, 6h, 24h, 7d) |
| Severity | Executive Overview, Incidents & Response | Shows only incidents/indicators at the selected severity levels |
| Source System | Threat Intelligence, Automation Health | Shows only data from the selected source systems |
| Search | Threat Intelligence, Incidents & Response | Text filter on name or observable value |
| Coverage Status | MITRE Coverage | Filters the coverage table to selected status categories |

### Severity color coding

Severity colors are applied consistently across all tables that display severity or status columns.

| Value | Color |
|---|---|
| critical | Red |
| high | Orange |
| medium | Yellow |
| low | Blue/neutral |
| Healthy | Green |
| Stale | Yellow |
| Failed | Red |

### Banner color reference

| Banner | Color | Trigger |
|---|---|---|
| System trust (Freshness) | 🔴 Red | Any pipeline has Failed status |
| System trust (Freshness) | 🟡 Yellow | Any pipeline is Stale, none Failed |
| System trust (Freshness) | 🟢 Green | All pipelines Healthy |
| Mock data warning | Grey caption | `USE_MOCK_DATA=true` in environment |
| Simulation Mode | 🔵 Blue | `simulation_mode` session state is True |

### Glossary

**MTTD** — Mean Time to Detect. The time between when a threat event occurred and when it was detected. Lower is better.

**MTTR** — Mean Time to Respond. The time between detection and resolution of a closed incident. Calculated only over closed incidents.

**Blind Spot** — A MITRE ATT&CK technique with no intelligence, hunt, or detection coverage. The highest-priority gap type.

**Coverage Status** — The classification of a MITRE technique based on what coverage exists: Detected, Hunted Only, Intel Only, or Blind Spot.

**Priority Score** — A numeric urgency score computed per item using signal weights: +5 for critical severity, +3 for high severity, +2 for MITRE technique mapped, +2 for active campaign association, +2 for related pipeline failure, +1 for observed within the last 60 minutes.

**Simulation Mode** — A toggleable state that injects synthetic data into the dashboard render path for testing and validation. Never affects live data.

**Command Mode** — A toggleable operational state that transforms the interface into an incident-driven command view, suppressing low-signal noise and surfacing only actionable intelligence.

**Debug Mode** — An engineering toggle that exposes raw DataFrames in the sidebar for inspection. Not for operational use.

**Freshness Threshold** — The maximum acceptable age of a job's last successful run, in minutes. Jobs older than their threshold are classified as Stale.

**Mock Data** — Synthetic data used when `USE_MOCK_DATA=true`. Clearly labelled on every page. Never used in production without explicit configuration.
