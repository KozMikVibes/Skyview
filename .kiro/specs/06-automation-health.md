# Spec 06: Automation Health

## Purpose
Provide visibility into ingestion, orchestration, and dashboard pipeline health.

## Status
Next

## User Story
As a security engineer, I want to see which automations are healthy, stale, or failing so that I can trust the dashboard and quickly respond to broken integrations.

## Data Sources
- future ingestion job metadata
- XSOAR playbook/job metadata
- future ETL job telemetry
- future cache refresh telemetry

## Required Elements
1. Automation health summary metrics
2. Job health table
3. Failed jobs section
4. Stale feed section
5. Last sync timestamps

## Required Job Fields
- job_name
- source_system
- status
- last_run
- duration_seconds
- records_processed
- errors

## Functional Requirements
- Clearly classify jobs as healthy, stale, or failed.
- Expose recent failures and last successful run time.
- Highlight stale sources that may degrade operator trust.
- Avoid presenting automation health as green if data is missing.

## Acceptance Criteria
- The page can render safe placeholders before real telemetry exists.
- Health categories are defined explicitly.
- Operators can quickly identify broken pipelines.

## Future Enhancements
- alerting thresholds
- paging or notification hooks
- dashboard freshness scoring