# Spec 05: Hunt Operations

## Purpose
Turn intelligence and ATT&CK mapping into an actionable hunting work queue.

## Status
Next

## User Story
As a threat hunter, I want a page showing hunt hypotheses, ownership, status, and recommended hunts so that I can operate a consistent hunt program rather than ad hoc searching.

## Data Sources
- future hunt-tracking dataset
- MITRE coverage outputs
- OpenCTI actor/campaign/technique relationships
- XSOAR incident correlations

## Required Elements
1. Hunt queue table
2. Recommended hunts section
3. Hunt status breakdown
4. Hunt outcome summary
5. Hunt-to-detection conversion metric

## Required Hunt Fields
- hunt_id
- name
- hypothesis
- technique_id
- owner
- status
- created_at
- completed_at
- result
- findings_count
- detection_created

## Functional Requirements
- Recommended hunts should prioritize:
  - high-confidence intel
  - repeated techniques
  - incident overlap
  - ATT&CK blind spots
- The page should distinguish:
  - planned hunts
  - active hunts
  - completed hunts
  - hunts resulting in detections
- Hunt recommendation logic must live in services.

## Acceptance Criteria
- Hunt status and recommendations render from mock or placeholder datasets.
- Priority logic is explicit and testable.
- Page supports future integration with real hunt tracking without major redesign.

## Future Enhancements
- owner assignment workflow
- hunt template packs
- query snippets by telemetry source