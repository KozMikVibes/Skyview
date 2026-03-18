# Spec 04: MITRE Coverage

## Purpose
Expose coverage posture across intelligence, hunting, and detections using MITRE ATT&CK as the organizing model.

## Status
Next

## User Story
As a threat hunting or detection engineering lead, I want to see where we have ATT&CK intelligence, hunts, detections, or blind spots so that I can prioritize engineering work.

## Data Sources
- OpenCTI MITRE technique relationships
- XSOAR incident technique mappings
- future hunt-tracking dataset
- future detection coverage dataset

## Required Elements
1. Coverage summary metrics
2. Coverage status table
3. Top uncovered techniques
4. ATT&CK heatmap or matrix-inspired view
5. Blind spot list

## Coverage Status Logic
- Detected
- Hunted Only
- Intel Only
- Blind Spot

## Functional Requirements
- Build an internal technique coverage dataset.
- Aggregate counts for:
  - intelligence presence
  - incident presence
  - hunt presence
  - detection presence
- Derive `coverage_status` using the steering data contract.
- Make blind spots easy to identify and sort.

## Acceptance Criteria
- Coverage status is calculated consistently.
- Techniques with no signal surface as blind spots.
- The page can function with partial data and still show useful output.
- The logic is implemented in services, not in page code.

## Future Enhancements
- tactic filters
- actor-specific ATT&CK coverage
- direct hunt creation suggestions