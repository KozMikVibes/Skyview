# Requirements Document

## Introduction

This feature transforms the existing single-tenant Skyview (Streamlit-based) into a
production-grade, multi-tenant SOC-as-a-Service (SOCaaS) platform. The platform must support multiple
client organizations (tenants) with strict data isolation, role-based access control (RBAC), analyst
action capabilities, XSOAR playbook execution, comprehensive audit logging, and a monetization tier
model for client onboarding.

The existing architecture (integrations → services → presentation layers) is preserved and extended.
New layers are introduced for authentication, tenant context enforcement, permissions, and audit.

---

## Glossary

- **Platform**: The SOCaaS application being specified in this document.
- **Tenant**: A client organization onboarded to the Platform, identified by a unique `tenant_id`.
- **User**: An authenticated individual associated with exactly one Tenant and one Role.
- **Role**: A named permission group assigned to a User. Valid roles: `viewer`, `analyst`, `engineer`, `admin`.
- **Permission**: A discrete capability gate. Valid permissions: `view_dashboard`, `run_hunts`, `execute_playbooks`, `manage_users`, `configure_integrations`.
- **Tenant_Context**: The runtime object that binds a User's session to their Tenant and Role.
- **Auth_Module**: The authentication and session management subsystem (`auth/`).
- **RBAC_Module**: The role and permission enforcement subsystem (`auth/auth_rbac.py`).
- **Data_Access_Layer**: The centralized data retrieval subsystem (`core/data_access.py`) that injects `tenant_id` into all queries.
- **Audit_Logger**: The subsystem that records all security-relevant events (`core/audit.py`).
- **XSOAR_Client**: The integration client for Cortex XSOAR playbook execution and incident management (`integrations/xsoar_client.py`).
- **OpenCTI_Client**: The integration client for threat intelligence (`integrations/opencti_client.py`).
- **Tier**: A monetization level that controls which features a Tenant may access.
- **Feature_Flag**: A runtime gate that blocks access to capabilities not included in a Tenant's Tier.
- **Playbook**: An automated response workflow executed via XSOAR.
- **IOC**: Indicator of Compromise — an observable value (IP, domain, hash) used in threat operations.
- **OIDC**: OpenID Connect — the authentication protocol used for user login.
- **Entra_ID**: Microsoft Azure Active Directory / Entra ID, the preferred OIDC identity provider.
- **Secrets_Store**: The `.streamlit/secrets.toml` file or equivalent environment-controlled secret store.

---

## Requirements

### Requirement 1: Multi-Tenant Data Model

**User Story:** As a platform operator, I want each user to be associated with a tenant, role, and permission set, so that the platform can enforce strict data boundaries between client organizations.

#### Acceptance Criteria

1. THE Platform SHALL associate every User with exactly one `tenant_id`, one `Role`, and a set of `Permission` values derived from that Role.
2. THE Platform SHALL define the following Role-to-Permission mappings:
   - `viewer`: `view_dashboard`
   - `analyst`: `view_dashboard`, `run_hunts`
   - `engineer`: `view_dashboard`, `run_hunts`, `execute_playbooks`, `configure_integrations`
   - `admin`: `view_dashboard`, `run_hunts`, `execute_playbooks`, `manage_users`, `configure_integrations`
3. THE Data_Access_Layer SHALL expose a `get_user_tenant(user_id)` function that returns the `tenant_id` and `Role` for a given authenticated User.
4. THE Data_Access_Layer SHALL expose an `enforce_tenant_access(data, tenant_id)` function that filters any data collection to records belonging to the specified `tenant_id`.
5. IF a User's `tenant_id` cannot be resolved from the identity mapping, THEN THE Auth_Module SHALL deny access and display an explicit "Tenant not authorized" error.

---

### Requirement 2: Tenant Data Isolation

**User Story:** As a security-conscious platform operator, I want all data queries to be scoped to the requesting user's tenant, so that no user can ever access another tenant's data.

#### Acceptance Criteria

1. THE Data_Access_Layer SHALL expose a single `get_data(source, tenant_id, filters)` function as the only permitted data retrieval interface for all UI pages.
2. THE Data_Access_Layer SHALL inject `tenant_id` automatically into every query executed through `get_data`.
3. WHEN a UI page requests data, THE Data_Access_Layer SHALL reject any call that does not supply a `tenant_id`.
4. THE Platform SHALL prohibit direct integration client calls (e.g., `XSOARClient`, `OpenCTIClient`) from UI page code; all data access MUST route through the Data_Access_Layer.
5. THE Data_Access_Layer SHALL log every data access event via the Audit_Logger with fields: `timestamp`, `user`, `tenant_id`, `action`, `resource`, `details`.
6. WHEN `enforce_tenant_access` is called with a data collection containing records from multiple tenants, THE Data_Access_Layer SHALL return only records where `tenant_id` matches the supplied value.

---

### Requirement 3: OIDC Authentication and Tenant Mapping

**User Story:** As a user, I want to log in using my organizational identity provider, so that I don't need a separate platform credential.

#### Acceptance Criteria

1. THE Auth_Module SHALL authenticate users via OIDC, with Microsoft Entra ID as the preferred identity provider.
2. WHEN a user completes OIDC login, THE Auth_Module SHALL resolve the user's `tenant_id` by looking up their email address in the Secrets_Store tenant mapping.
3. THE Auth_Module SHALL store the resolved `tenant_id`, `Role`, and `Permission` set in the user's session via `Tenant_Context`.
4. IF an authenticated user's email address has no matching entry in the tenant mapping, THEN THE Auth_Module SHALL deny session creation and display an explicit "No tenant mapping found for this account" message.
5. THE Auth_Module SHALL not expose OIDC tokens, client secrets, or API keys in any UI element or log output.
6. THE Secrets_Store SHALL be the sole location for OIDC client credentials, tenant-email mappings, and integration API keys.
7. WHERE Azure AD group claims are configured for a Tenant, THE Auth_Module SHALL use group membership to derive the user's Role in place of the static mapping.

---

### Requirement 4: Role-Based Access Control (RBAC)

**User Story:** As a platform operator, I want every action and page to enforce the user's role and permissions, so that users cannot perform operations outside their authorized scope.

#### Acceptance Criteria

1. THE RBAC_Module SHALL validate the user's `Permission` set before rendering any page or executing any action.
2. WHEN a user attempts to access a page requiring a `Permission` they do not hold, THE RBAC_Module SHALL block rendering and display an explicit "Access denied — insufficient permissions" message.
3. WHEN a user attempts to execute an action (e.g., run playbook, block indicator) requiring a `Permission` they do not hold, THE RBAC_Module SHALL reject the action and display an explicit "Action not permitted for your role" message.
4. THE RBAC_Module SHALL expose a `has_permission(user, permission)` function that returns a boolean without side effects.
5. THE RBAC_Module SHALL expose a `require_permission(user, permission)` function that raises an `AccessDeniedError` when the user lacks the specified `Permission`.
6. THE Platform SHALL enforce RBAC checks server-side on every action invocation, not only at the UI rendering layer.

---

### Requirement 5: Feature Flags and Monetization Tiers

**User Story:** As a platform operator, I want to gate features by subscription tier, so that tenants only access capabilities included in their purchased plan.

#### Acceptance Criteria

1. THE Platform SHALL define four monetization tiers with the following feature sets:
   - Tier 1: `view_dashboard` only
   - Tier 2: Tier 1 features plus `run_hunts`
   - Tier 3: Tier 2 features plus `execute_playbooks`
   - Tier 4: Tier 3 features plus `manage_users` and `configure_integrations`
2. THE Platform SHALL store each Tenant's assigned Tier in the Secrets_Store or tenant configuration.
3. THE Platform SHALL expose a `has_feature(tenant_id, feature_name)` function that returns `True` only when the Tenant's Tier includes the specified feature.
4. WHEN `has_feature(tenant_id, feature_name)` returns `False`, THE Platform SHALL block access to the corresponding UI section and display an explicit "This feature is not available on your current plan" message.
5. THE Platform SHALL not raise an unhandled exception when a feature is blocked; the block MUST be a graceful, user-visible gate.

---

### Requirement 6: Analyst Action Capabilities

**User Story:** As a SOC analyst, I want to take response actions directly from the dashboard, so that I can act on threats without switching to a separate tool.

#### Acceptance Criteria

1. WHEN a user with the `run_hunts` permission selects "Run Hunt" on a technique, THE Platform SHALL submit a hunt initiation request and display a confirmation with the resulting hunt identifier.
2. WHEN a user with the `execute_playbooks` permission selects "Block Indicator" on an IOC, THE Platform SHALL invoke the XSOAR_Client `block_indicator(ioc_value, ioc_type, tenant_id)` function and display the XSOAR response status.
3. WHEN a user with the `execute_playbooks` permission selects "Enrich IOC" on an indicator, THE Platform SHALL invoke the XSOAR_Client `enrich_indicator(ioc_value, tenant_id)` function and display the enrichment result.
4. WHEN a user with the `execute_playbooks` permission selects "Run Playbook" on an incident, THE Platform SHALL invoke the XSOAR_Client `run_playbook(playbook_name, inputs, tenant_id)` function and display the execution status.
5. IF an action invocation fails due to an integration error, THEN THE Platform SHALL display an explicit error message including the failure reason, without exposing raw API credentials or internal stack traces.
6. THE Platform SHALL record every analyst action in the Audit_Logger before the action is dispatched to the integration.
7. WHEN a user without the required permission attempts an action, THE RBAC_Module SHALL block the action before any integration call is made.

---

### Requirement 7: XSOAR Integration

**User Story:** As a SOC engineer, I want the platform to execute XSOAR playbooks and retrieve incident data, so that response workflows are accessible from the unified dashboard.

#### Acceptance Criteria

1. THE XSOAR_Client SHALL expose a `run_playbook(playbook_name, inputs, tenant_id)` function that submits a playbook execution request to the XSOAR API and returns the execution ID and status.
2. THE XSOAR_Client SHALL expose a `get_incidents(tenant_id, size)` function that retrieves incidents scoped to the specified `tenant_id`.
3. THE XSOAR_Client SHALL expose a `block_indicator(ioc_value, ioc_type, tenant_id)` function that triggers the appropriate XSOAR blocking playbook.
4. THE XSOAR_Client SHALL expose an `enrich_indicator(ioc_value, tenant_id)` function that triggers the XSOAR enrichment playbook and returns structured enrichment results.
5. THE XSOAR_Client SHALL load API credentials exclusively from the Secrets_Store and SHALL NOT accept credentials as function arguments.
6. THE XSOAR_Client SHALL apply retry logic with exponential backoff (minimum 1s, maximum 8s, maximum 3 attempts) to all outbound API calls.
7. THE XSOAR_Client SHALL enforce TLS certificate verification on all outbound requests, with opt-out available only via an explicit environment variable.
8. THE XSOAR_Client SHALL apply a configurable request timeout to all outbound API calls, defaulting to 30 seconds.
9. IF the XSOAR API returns an error response, THEN THE XSOAR_Client SHALL raise a structured exception containing the HTTP status code and sanitized error message.

---

### Requirement 8: Audit Logging

**User Story:** As a compliance officer, I want every security-relevant action to be logged with full context, so that I can reconstruct any user's activity for audit and regulatory purposes.

#### Acceptance Criteria

1. THE Audit_Logger SHALL record an event for each of the following action types: `login`, `page_access`, `data_query`, `playbook_execution`, `admin_action`.
2. THE Audit_Logger SHALL record every event with the following fields: `timestamp` (ISO 8601 UTC), `user`, `tenant_id`, `action`, `resource`, `details`.
3. THE Audit_Logger SHALL write audit events to a durable, append-only log sink (file or external service) configured via the Secrets_Store.
4. THE Audit_Logger SHALL NOT include raw API credentials, OIDC tokens, or full indicator/incident payloads in log entries.
5. WHEN a login event occurs, THE Audit_Logger SHALL record the user identity, `tenant_id`, and login outcome (success or failure reason).
6. WHEN a playbook execution is requested, THE Audit_Logger SHALL record the event before the XSOAR_Client call is dispatched.
7. WHEN an admin action (user management, integration configuration) is performed, THE Audit_Logger SHALL record the action, the target resource, and the before/after state summary.
8. IF the Audit_Logger fails to write an event, THEN THE Platform SHALL log the failure to the application error log and SHALL NOT silently discard the event.

---

### Requirement 9: Admin Panel

**User Story:** As a tenant admin, I want to manage users and view tenant configuration within my tenant boundary, so that I can onboard and offboard analysts without platform operator involvement.

#### Acceptance Criteria

1. THE Platform SHALL provide an Admin Panel page accessible only to users with the `manage_users` permission.
2. WHEN an admin views the Admin Panel, THE Platform SHALL display only users belonging to the admin's own `tenant_id`.
3. WHEN an admin creates a user, THE Platform SHALL associate the new user with the admin's `tenant_id` and require a valid Role assignment.
4. WHEN an admin updates a user's Role, THE Platform SHALL validate that the new Role is one of the defined valid roles before persisting the change.
5. WHEN an admin deactivates a user, THE Platform SHALL revoke that user's session and prevent future logins without deleting the audit history.
6. THE Admin Panel SHALL NOT permit an admin to assign roles or permissions that exceed their own permission set.
7. THE Admin Panel SHALL NOT display users from other tenants under any filter or search condition.

---

### Requirement 10: Tenant Configuration

**User Story:** As a platform operator, I want each tenant to have an isolated configuration, so that integration endpoints, API keys, and tier settings are managed per client.

#### Acceptance Criteria

1. THE Platform SHALL store per-tenant configuration (XSOAR endpoint, OpenCTI endpoint, Tier, feature flags) in a `tenant_config` structure keyed by `tenant_id`.
2. THE Platform SHALL load tenant configuration from the Secrets_Store at session initialization and SHALL NOT re-read configuration on every request.
3. WHEN a tenant's XSOAR or OpenCTI endpoint is not configured, THE Platform SHALL display an explicit "Integration not configured for this tenant" message on affected pages rather than raising an unhandled error.
4. THE Platform SHALL validate that all required tenant configuration fields are present at startup and SHALL log a warning for any tenant with incomplete configuration.
5. THE Platform SHALL NOT expose one tenant's API credentials or endpoint configuration to another tenant's session.

---

### Requirement 11: Security Hardening

**User Story:** As a security engineer, I want the platform to enforce secure defaults throughout, so that the attack surface is minimized and sensitive data is protected.

#### Acceptance Criteria

1. THE Platform SHALL sanitize all string values received from external API responses before rendering them in the UI.
2. THE Platform SHALL validate the structure of all external API responses before accessing individual fields.
3. THE Platform SHALL NOT permit UI page code to construct or execute raw data queries; all queries MUST route through the Data_Access_Layer.
4. THE Platform SHALL load all secrets (API keys, OIDC credentials, tenant mappings) exclusively from the Secrets_Store.
5. THE Platform SHALL NOT log secrets, tokens, or full sensitive payloads at any log level.
6. WHEN an unauthenticated request reaches any page, THE Auth_Module SHALL redirect the user to the login flow before rendering any content.
7. THE Platform SHALL enforce a session expiry policy; WHILE a session is expired, THE Auth_Module SHALL require re-authentication before granting access.

---

### Requirement 12: Client Onboarding

**User Story:** As a platform operator, I want a defined onboarding process for new tenants, so that clients can be activated quickly and consistently.

#### Acceptance Criteria

1. THE Platform SHALL support adding a new Tenant by creating a `tenant_id` entry in the tenant configuration with a Tier assignment, integration endpoints, and an initial admin user mapping.
2. WHEN a new Tenant is onboarded, THE Platform SHALL validate that the tenant configuration contains all required fields before activating the tenant.
3. THE Platform SHALL support deactivating a Tenant such that all users associated with that `tenant_id` are denied login without deleting audit history.
4. THE Platform SHALL provide a mechanism for the platform operator to list all active tenants and their assigned Tiers.
5. WHEN a Tenant is deactivated, THE Audit_Logger SHALL record the deactivation event with the operator identity and timestamp.
