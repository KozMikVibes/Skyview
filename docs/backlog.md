# Skyview Backlog

## Priority Legend
- P0 = immediate
- P1 = high value
- P2 = important but not urgent
- P3 = nice to have

---

## P0
### MITRE Coverage page
- create normalized MITRE coverage dataset
- derive coverage status:
  - Detected
  - Hunted Only
  - Intel Only
  - Blind Spot
- add coverage summary metrics
- add blind spot table
- add top uncovered techniques chart

### Service hardening
- centralize technique aggregation logic
- normalize missing fields safely
- improve API error handling
- improve page-level error states

### Testing
- add unit tests for:
  - indicator technique aggregation
  - coverage status logic
  - incident severity counts
  - open incident logic

---

## P1
### Hunt Operations page
- define mock hunt schema
- build hunt queue table
- build recommended hunts service
- track hunt status and outcomes
- add hunt-to-detection conversion metric

### Automation Health page
- define mock automation job schema
- build job health table
- add stale/failed status classification
- show last sync timestamps

### Usability
- add top-of-page filters
- add data freshness banner
- add source health notes

---

## P2
### Data and persistence
- add PostgreSQL snapshot storage
- store normalized indicators/incidents
- support historical trend charts
- add ETL snapshot timestamps

### Better intelligence pivots
- actor drilldown
- campaign drilldown
- technique drilldown
- report drilldown

### Better incident analysis
- incident age distribution
- owner-based slicing
- sourceBrand filtering
- severity-by-time trend

---

## P3
### Advanced platform features
- role-aware views
- exports (CSV / PDF)
- alerting on stale feeds
- richer ATT&CK matrix view
- write-back workflows after design review