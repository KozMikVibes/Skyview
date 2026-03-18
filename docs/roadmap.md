# Skyview Roadmap

## Product Goal
Build a threat-intelligence-driven SOC dashboard that unifies:
- OpenCTI intelligence
- XSOAR incident posture
- MITRE ATT&CK coverage
- hunt operations
- automation health

## Current Phase
Phase 1 — MVP

Implemented / in progress:
- Executive Overview
- Threat Intelligence
- Incidents & Response

Next:
- MITRE Coverage
- Hunt Operations
- Automation Health

---

## Phase 1 — MVP
### Objective
Deliver a usable internal dashboard that leadership and operators can review immediately.

### Pages
1. Executive Overview
2. Threat Intelligence
3. Incidents & Response

### Success Criteria
- App runs cleanly in WSL
- Mock data works by default
- Real OpenCTI/XSOAR credentials can be added via `.env`
- Charts and tables render without crashing on missing fields
- Page logic stays separate from service logic

---

## Phase 2 — Operational Intelligence
### Objective
Make the dashboard useful for prioritization and coverage analysis.

### Pages
4. MITRE Coverage
5. Hunt Operations
6. Automation Health

### Success Criteria
- MITRE blind spots are visible
- Hunt recommendations are derived from actual logic
- failed/stale ingestion pipelines are surfaced clearly
- service-layer logic is testable

---

## Phase 3 — Engineering Maturity
### Objective
Make the dashboard reliable enough for recurring operational use.

### Planned Enhancements
- persistence via PostgreSQL
- historical trend storage
- better filters
- export support
- stronger testing
- authentication / authorization design
- background refresh jobs

### Success Criteria
- dashboard can support historical reporting
- API fetches are decoupled from UI rendering
- stale data is detectable
- failures degrade safely

---

## Phase 4 — Advanced SOC Platform
### Objective
Turn the dashboard into a real engineering and hunting control plane.

### Planned Enhancements
- ATT&CK matrix heatmap
- actor-to-technique pivots
- hunt queue ownership
- hunt-to-detection conversion tracking
- automation telemetry from XSOAR jobs/playbooks
- optional DB-backed enrichment and scoring pipelines