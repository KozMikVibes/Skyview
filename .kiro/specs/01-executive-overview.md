# Spec 01: Executive Overview

## Purpose
Provide leadership and operators with a fast, high-signal summary of current SOC intelligence and incident posture.

## Status
MVP

## User Story
As a SOC leader or security engineer, I want a single overview page that shows open incidents, critical severity concentration, new indicators, top MITRE techniques, and top threat actors so that I can quickly understand current operational pressure and threat focus.

## Data Sources
- OpenCTI indicators
- XSOAR incidents

## Required Elements
1. KPI cards:
   - Open Incidents
   - High/Critical Incidents
   - New Indicators
   - Avg MTTR
   - Avg MTTD

2. Top Techniques chart
3. Top Actors chart

## Functional Requirements
- Pull incident data through the XSOAR integration client.
- Pull indicator data through the OpenCTI integration client.
- Normalize both datasets before calculations.
- Open incident count must treat non-closed incidents as open.
- High/Critical metric must count incidents whose normalized severity is high or critical.
- New Indicators should represent currently retrieved indicator volume in the MVP.
- Top Techniques should aggregate MITRE techniques from indicators.
- Top Actors should aggregate threat actors from indicators.

## Acceptance Criteria
- The page renders successfully with mock data enabled.
- KPI cards show numeric values without crashing on missing fields.
- Charts render when data exists.
- Informative empty states appear if there is no data.
- No raw API logic exists in page code beyond service/client usage.

## Error States
- If OpenCTI retrieval fails, show a visible data-source error for indicator-driven sections.
- If XSOAR retrieval fails, show a visible data-source error for incident-driven sections.
- If both fail, the page must still render with clear error messaging.

## Notes
This page is leadership-facing and should remain intentionally concise.