# Spec 02: Threat Intelligence

## Purpose
Provide a working intelligence view that exposes current indicators, actor/campaign concentration, latest reports, and source distribution.

## Status
MVP

## User Story
As a threat hunter or detection engineer, I want to see indicators, threat actor concentration, campaign concentration, latest reports, and intel source counts so that I can convert intelligence into hunts and detections.

## Data Sources
- OpenCTI indicators
- future OpenCTI report and threat actor enrichment endpoints

## Required Elements
1. Indicators table
2. Actor view
3. Campaign view
4. Latest reports table
5. Source counts chart

## Required Table Fields
Indicators table should include:
- name
- observable_value
- confidence
- x_opencti_score
- threat_actors
- campaigns
- sources
- mitre_techniques
- created_at

## Functional Requirements
- Normalize indicators using the internal indicator contract.
- Actor view must count occurrences of threat actor relationships in indicators.
- Campaign view must count occurrences of campaign relationships in indicators.
- Latest reports must aggregate report names associated with indicators.
- Source counts must count source occurrences across indicators.
- The page must render even if some fields are missing from the source system.

## Acceptance Criteria
- The indicators table renders with mock data.
- Actor and campaign views correctly aggregate list-like fields.
- Reports render as a table with counts.
- Source counts render as a summary chart.
- Empty states render instead of tracebacks.

## Error States
- If indicators cannot be retrieved, render a clear page-level error and avoid partial broken widgets.

## Future Enhancements
- filter by date range
- filter by actor, campaign, or technique
- report freshness indicators
- clickable pivot from actor to related techniques