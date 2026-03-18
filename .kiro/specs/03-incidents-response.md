# Spec 03: Incidents & Response

## Purpose
Expose current incident posture, response performance, severity mix, status mix, and alert-source concentration.

## Status
MVP

## User Story
As a SOC analyst or engineering lead, I want to view incidents, severity distribution, status distribution, MTTR, MTTD, and top alert sources so that I can assess operational load and response effectiveness.

## Data Sources
- XSOAR incidents

## Required Elements
1. Avg MTTR metric
2. Avg MTTD metric
3. Incident table
4. Severity trends chart
5. Status trends chart
6. Top alert sources chart

## Required Table Fields
- name
- severity
- status
- sourceBrand
- owner
- created
- closed
- mttd_minutes
- mttr_minutes
- alert_source
- mitre_techniques

## Functional Requirements
- Normalize incident data before metric or chart logic.
- MTTR must be calculated from numeric-safe incident values.
- MTTD must be calculated from numeric-safe incident values.
- Severity trends must count severity categories.
- Status trends must count status categories.
- Top alert sources must count alert source field occurrences.
- The page must tolerate partial or missing incident fields.

## Acceptance Criteria
- The page renders with mock data.
- MTTR and MTTD display numeric values.
- Severity and status charts render if data is present.
- Top alert sources renders correctly.
- Table renders without requiring all source records to have identical fields.

## Error States
- If incident retrieval fails, render a clear error state for the page.
- If some metrics cannot be computed, show "Unavailable" or equivalent safe messaging.

## Future Enhancements
- incident age distribution
- SLA breach indicators
- filtering by owner or severity
- relationship view between incidents and MITRE techniques