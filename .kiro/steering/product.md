# Product Steering: Skyview

## Product Name
Skyview

## Product Purpose
Skyview is an internal security operations application that provides a unified view of:

- threat intelligence
- incident response activity
- MITRE ATT&CK coverage
- hunt operations
- automation health

The product is intended to help SOC analysts, threat hunters, detection engineers, and security leadership answer operational questions quickly and consistently.

## Core Objectives
1. Convert threat intelligence into operational visibility.
2. Expose the relationship between intelligence, incidents, hunts, and detections.
3. Reduce blind spots in MITRE ATT&CK coverage.
4. Surface the health of ingestion, orchestration, and automation pipelines.
5. Support better prioritization for threat hunting and detection engineering.

## Primary Users
- SOC Analysts
- Threat Hunters
- Detection Engineers
- SOC Leadership
- Security Engineering leadership

## Primary Data Sources
- OpenCTI
- Cortex XSOAR
- Additional future sources may include XDR, SIEM, threat feeds, enrichment systems, and ticketing platforms.

## MVP Scope
The MVP includes:
- Executive Overview
- Threat Intelligence
- Incidents & Response

## Post-MVP Scope
The next phase includes:
- MITRE Coverage
- Hunt Operations
- Automation Health

## Out of Scope for MVP
- direct response actions from the UI
- user management
- complex RBAC
- write-back into XSOAR or OpenCTI
- multi-tenant deployment
- historical warehousing beyond lightweight cached views

## Product Principles
- Operational clarity over visual novelty
- Security over convenience
- Fast internal usability over pixel-perfect polish
- Strong typing and normalization over ad hoc data handling
- Explicit error states over silent failure
- Reusable services over page-local business logic