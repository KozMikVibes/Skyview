# Requirements Document

## Introduction

The SOC Command Mode feature adds a keyboard-driven command palette to Skyview. Analysts and engineers can invoke it with a hotkey, type a command or action name, select from filtered results, and execute response actions — all without touching the mouse. The palette integrates directly with the existing ActionService pipeline (RBAC → PolicyEngine → ApprovalWorkflow → ExecutionService → VendorAdapter) and the audit log. It is designed for power users who need to act quickly during active incidents.

Because Streamlit does not natively support global hotkeys, the palette is surfaced via a persistent sidebar trigger and a keyboard-accessible text input that receives focus on activation. The implementation must not bypass any existing security controls.

## Glossary

- **Command_Palette**: The overlay UI component that accepts keyboard input, filters available commands, and dispatches the selected command.
- **Command**: A named, executable operation registered in the Command_Registry. Each command maps to an action, a required permission, and a set of parameters.
- **Command_Registry**: The in-process registry that holds all available commands for the current session, filtered by the authenticated user's permissions.
- **ActionService**: The existing service (`core/action_service.py`) that enforces RBAC, policy evaluation, approval routing, and audit logging for all response actions.
- **Activation_Trigger**: The UI control (sidebar button or keyboard shortcut) that opens the Command_Palette.
- **Command_Input**: The text field inside the Command_Palette that accepts the user's search query.
- **Fuzzy_Filter**: The client-side algorithm that ranks and filters Command_Registry entries against the current Command_Input value.
- **Confirmation_Step**: The inline form rendered inside the Command_Palette after a command is selected, collecting required parameters before dispatch.
- **Audit_Log**: The append-only structured log managed by `core/audit.py`.
- **RBAC**: Role-Based Access Control as defined in `core/permissions.py` and `auth/auth_rbac.py`.
- **Approval_Workflow**: The existing approval pipeline in `core/approval_workflow.py` that queues high-risk actions for human review.
- **Session_State**: Streamlit's `st.session_state`, which holds the authenticated user's identity, role, permissions, tenant_id, and injected services.

---

## Requirements

### Requirement 1: Command Palette Activation

**User Story:** As a SOC analyst, I want to open a command palette from any page without using the mouse, so that I can act quickly during an active incident.

#### Acceptance Criteria

1. THE Command_Palette SHALL be accessible from every page of Skyview without requiring navigation away from the current page.
2. WHEN the Activation_Trigger is selected, THE Command_Palette SHALL open and move keyboard focus to the Command_Input field within 300 milliseconds.
3. WHEN the Command_Palette is open and the user presses the Escape key, THE Command_Palette SHALL close and return focus to the previously active element.
4. WHILE the Command_Palette is open, THE Command_Palette SHALL remain visible until the user explicitly closes it or successfully dispatches a command.
5. THE Activation_Trigger SHALL be rendered in the sidebar and SHALL be visible to all authenticated users regardless of role.

---

### Requirement 2: Command Registry and Permission Filtering

**User Story:** As a SOC analyst, I want the command palette to show only the commands I am permitted to run, so that I never see options that will be denied.

#### Acceptance Criteria

1. THE Command_Registry SHALL contain one entry for each available action: `enrich_ioc`, `block_indicator`, and `isolate_host`.
2. WHEN the Command_Palette is opened, THE Command_Registry SHALL be filtered to include only commands for which the authenticated user holds the required permission, as defined in `core/permissions.py`.
3. THE Command_Registry SHALL require `PERM_RUN_HUNTS` for the `enrich_ioc` command.
4. THE Command_Registry SHALL require `PERM_EXECUTE_PLAYBOOKS` for the `block_indicator` command.
5. THE Command_Registry SHALL require `PERM_EXECUTE_PLAYBOOKS` for the `isolate_host` command.
6. IF the authenticated user holds no command-eligible permissions, THEN THE Command_Palette SHALL display an explicit message stating that no commands are available for the current role.
7. THE Command_Registry SHALL source the user's permissions exclusively from `st.session_state["permissions"]` and SHALL NOT re-derive permissions from any other source.

---

### Requirement 3: Command Search and Selection

**User Story:** As a SOC analyst, I want to type a partial command name and see filtered results instantly, so that I can find and select commands without memorizing exact names.

#### Acceptance Criteria

1. WHEN the user types in the Command_Input field, THE Fuzzy_Filter SHALL update the displayed command list to show only commands whose name or description contains the input string (case-insensitive substring match at minimum).
2. WHEN the Command_Input field is empty, THE Command_Palette SHALL display all commands available to the current user.
3. WHEN the filtered command list contains results, THE Command_Palette SHALL display each result with its command name, a one-line description, and the required permission label.
4. WHEN the filtered command list is empty, THE Command_Palette SHALL display an explicit "No matching commands" message.
5. WHEN the user selects a command from the filtered list, THE Command_Palette SHALL advance to the Confirmation_Step for that command.
6. THE Command_Palette SHALL display commands in a consistent, deterministic order when the Command_Input field is empty.

---

### Requirement 4: Command Parameter Collection (Confirmation Step)

**User Story:** As a SOC analyst, I want to fill in required parameters inline before executing a command, so that I can complete the full action without leaving the palette.

#### Acceptance Criteria

1. WHEN the `enrich_ioc` command is selected, THE Confirmation_Step SHALL collect: IOC value (required, non-empty string) and IOC type (required, one of: `ip`, `domain`, `url`, `hash`).
2. WHEN the `block_indicator` command is selected, THE Confirmation_Step SHALL collect: indicator value (required, non-empty string), indicator type (required, one of: `ip`, `domain`, `url`, `hash`), and severity (required, one of: `critical`, `high`, `medium`, `low`, `unknown`).
3. WHEN the `isolate_host` command is selected, THE Confirmation_Step SHALL collect: hostname (required, non-empty string), asset class (required, one of: `workstation`, `server`, `domain_controller`, `unknown`), and isolation reason (optional free-text string).
4. IF a required parameter field is empty when the user attempts to submit, THEN THE Confirmation_Step SHALL display a field-level validation error and SHALL NOT dispatch the command.
5. THE Confirmation_Step SHALL display a "Back" control that returns the user to the command search view without dispatching the command.
6. THE Confirmation_Step SHALL display a clearly labelled submit control that initiates command dispatch.

---

### Requirement 5: Command Dispatch via ActionService

**User Story:** As a SOC analyst, I want commands executed through the same pipeline as the existing response action panels, so that all security controls remain in effect.

#### Acceptance Criteria

1. WHEN the user submits a command from the Confirmation_Step, THE Command_Palette SHALL dispatch the action exclusively through `ActionService.request_action()` using the parameters collected in the Confirmation_Step.
2. THE Command_Palette SHALL construct the `ActionService` instance using identity values sourced exclusively from `st.session_state` (`user`, `tenant_id`, `permissions`, `role`, `environment`) and SHALL NOT accept identity values from Command_Input or any other UI field.
3. WHEN `ActionService.request_action()` returns an outcome with status `"executed"`, THE Command_Palette SHALL display a success message including the vendor name and playbook run ID.
4. WHEN `ActionService.request_action()` returns an outcome with status `"pending_approval"`, THE Command_Palette SHALL display an informational message including the approval request ID and the policy reason.
5. WHEN `ActionService.request_action()` raises `AccessDeniedError`, THE Command_Palette SHALL display the denial reason and SHALL NOT close automatically.
6. WHEN `ActionService.request_action()` raises `ActionError`, THE Command_Palette SHALL display the error message and SHALL NOT close automatically.
7. WHILE a command dispatch is in progress, THE Command_Palette SHALL display a loading indicator and SHALL disable the submit control to prevent duplicate submissions.

---

### Requirement 6: Audit Logging of Command Palette Invocations

**User Story:** As a security engineer, I want every command palette invocation and dispatch to be audit-logged, so that there is a complete record of keyboard-driven actions.

#### Acceptance Criteria

1. WHEN the Command_Palette is opened by an authenticated user, THE Audit_Log SHALL record an event with action `"command_palette_opened"`, the user's email, and the tenant_id.
2. WHEN a command is dispatched via the Command_Palette, THE Audit_Log SHALL record the dispatch event through the existing `ActionService` audit path in `core/audit.py` — no additional audit call is required for the dispatch itself.
3. WHEN a command dispatch is denied due to RBAC or policy, THE Audit_Log SHALL record the denial through the existing `ActionService` audit path.
4. THE Audit_Log SHALL record the `"command_palette_opened"` event using `core/audit.log_action()` and SHALL NOT include the user's raw input text in the audit record.

---

### Requirement 7: RBAC Enforcement at Dispatch Time

**User Story:** As a security engineer, I want RBAC to be enforced at the moment of dispatch — not just at render time — so that permission changes mid-session cannot be exploited.

#### Acceptance Criteria

1. WHEN a command is dispatched, THE ActionService SHALL re-validate the user's permissions against the required permission for the action before any vendor call is made.
2. IF the user's session permissions have been revoked between palette open and dispatch, THEN THE ActionService SHALL raise `AccessDeniedError` and THE Command_Palette SHALL display the denial reason.
3. THE Command_Palette SHALL NOT cache or store a copy of the user's permissions independently of `st.session_state["permissions"]`.

---

### Requirement 8: Approval Workflow Integration

**User Story:** As a SOC analyst, I want the command palette to handle approval-required outcomes transparently, so that I know when my action is queued rather than executed.

#### Acceptance Criteria

1. WHEN `ActionService.request_action()` returns `"pending_approval"`, THE Command_Palette SHALL display the approval request ID and the policy reason in a clearly distinguishable informational state (not an error state).
2. WHEN an action is queued for approval via the Command_Palette, THE Approval_Workflow SHALL create the approval request through the same `core/approval_workflow.py` path used by the existing response action panels.
3. THE Command_Palette SHALL NOT provide controls to approve or reject pending requests — that workflow remains on the Approvals page.

---

### Requirement 9: Keyboard Navigation

**User Story:** As a power user, I want to navigate the command palette entirely by keyboard, so that I never need to reach for the mouse during an incident.

#### Acceptance Criteria

1. WHEN the Command_Palette is open and the Command_Input field has focus, THE Command_Palette SHALL allow the user to move selection through the filtered command list using the Tab key or arrow-equivalent controls available in the Streamlit rendering environment.
2. WHEN a command is highlighted in the filtered list, THE Command_Palette SHALL allow the user to confirm selection using the Enter key.
3. WHEN the Confirmation_Step is active, THE Command_Palette SHALL allow the user to move between parameter fields using the Tab key.
4. WHEN the Confirmation_Step is active, THE Command_Palette SHALL allow the user to submit the form using the Enter key when the submit control has focus.
5. THE Command_Palette SHALL NOT require mouse interaction at any step of the command search, selection, parameter entry, or submission flow.

---

### Requirement 10: Page-Agnostic Rendering

**User Story:** As a SOC analyst, I want the command palette to be available on every page without duplicating code, so that I can invoke it from wherever I am working.

#### Acceptance Criteria

1. THE Command_Palette component SHALL be implemented as a single reusable component in `app/components/`.
2. WHEN the Command_Palette component is imported and called on any page, THE Command_Palette SHALL render the Activation_Trigger and manage its own open/closed state via `st.session_state`.
3. THE Command_Palette SHALL use a namespaced `st.session_state` key (e.g. `"cmd_palette_open"`) to avoid collisions with other page-level state.
4. THE Command_Palette component SHALL NOT import or depend on any page-specific module.
