# Data Contracts Steering

## Purpose
All raw data from integrations must be normalized into internal schemas before use.

## Indicators Contract
Expected normalized indicator fields:
- id
- name
- description
- pattern
- confidence
- x_opencti_score
- created_at
- updated_at
- observable_value
- indicator_types
- sources
- threat_actors
- campaigns
- reports
- mitre_techniques

Rules:
- list-like fields should remain lists where possible
- missing fields should be added as null/empty-safe values
- confidence and score fields should remain numeric where possible

## Incidents Contract
Expected normalized incident fields:
- id
- name
- severity
- status
- sourceBrand
- owner
- created
- closed
- mttd_minutes
- mttr_minutes
- mitre_techniques
- alert_source

Rules:
- severity should be normalized for comparison logic
- status should support open vs closed logic
- MTTD and MTTR must be numeric-safe
- missing fields must be added before page rendering

## MITRE Coverage Contract
Expected fields:
- technique_id
- technique_name
- tactic
- intel_count
- incident_count
- hunt_count
- detection_count
- coverage_status

Coverage status logic:
- Detected: detection_count > 0
- Hunted Only: hunt_count > 0 and detection_count == 0
- Intel Only: intel_count > 0 and hunt_count == 0 and detection_count == 0
- Blind Spot: all counts are 0

## Hunt Contract
Expected fields:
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

## Automation Health Contract
Expected fields:
- job_name
- source_system
- status
- last_run
- duration_seconds
- records_processed
- errors

## General Rules
- normalize before aggregate
- ensure required columns exist
- keep raw-to-normalized mappings explicit
- do not embed fragile assumptions in page code