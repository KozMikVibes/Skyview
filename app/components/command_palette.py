from __future__ import annotations

"""SOC Command Palette — keyboard-driven action execution component.

Usage (add to any page, after enforce_page_auth()):

    from app.components.command_palette import render_command_palette
    render_command_palette()

The palette is activated via the sidebar trigger button.  It renders as a
full-width modal-style overlay using Streamlit's native form + container
primitives.

Security contract:
  - Identity (user, tenant_id, role, permissions) is ALWAYS read from
    st.session_state as set by the auth layer.  It is NEVER accepted from
    form inputs.
  - All parameters are validated and normalized before dispatch.
  - Execution goes ONLY through ActionService.request_action().
  - No direct calls to ExecutionService, VendorAdapters, or XSOAR.
  - Audit events are written for every palette open, command selection,
    submission, and result.

State keys used (prefixed cp_ to avoid collisions):
    cp_open          — bool: palette is visible
    cp_step          — str: "search" | "params" | "confirm" | "result"
    cp_command_id    — str: selected command id
    cp_params        — dict: collected parameter values
    cp_result        — dict: last dispatch result
    cp_search_query  — str: current search input
    cp_error         — str | None: validation error message
    cp_submitted     — bool: idempotency guard (reset on new command)
"""

import logging
from typing import Any

import streamlit as st

from core.command_registry import (
    CommandDefinition,
    filter_commands,
    fuzzy_search,
    get_command,
)
from core.command_validation import ValidationError, validate_all_params, detect_ioc_type
from core.action_service import (
    AccessDeniedError,
    ActionError,
    ActionOutcome,
    ActionService,
)
from core.audit import log_event

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Session state keys
# ---------------------------------------------------------------------------
_K_OPEN = "cp_open"
_K_STEP = "cp_step"
_K_CMD_ID = "cp_command_id"
_K_PARAMS = "cp_params"
_K_RESULT = "cp_result"
_K_QUERY = "cp_search_query"
_K_ERROR = "cp_error"
_K_SUBMITTED = "cp_submitted"


def _init_state() -> None:
    defaults: dict[str, Any] = {
        _K_OPEN: False,
        _K_STEP: "search",
        _K_CMD_ID: None,
        _K_PARAMS: {},
        _K_RESULT: None,
        _K_QUERY: "",
        _K_ERROR: None,
        _K_SUBMITTED: False,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _reset_palette() -> None:
    """Reset palette to closed/idle state."""
    st.session_state[_K_OPEN] = False
    st.session_state[_K_STEP] = "search"
    st.session_state[_K_CMD_ID] = None
    st.session_state[_K_PARAMS] = {}
    st.session_state[_K_RESULT] = None
    st.session_state[_K_QUERY] = ""
    st.session_state[_K_ERROR] = None
    st.session_state[_K_SUBMITTED] = False


def _open_palette(user: str, tenant_id: str) -> None:
    st.session_state[_K_OPEN] = True
    st.session_state[_K_STEP] = "search"
    st.session_state[_K_SUBMITTED] = False
    _audit("command_palette_opened", user, tenant_id, command_id=None, outcome="success")


# ---------------------------------------------------------------------------
# Audit helpers
# ---------------------------------------------------------------------------

def _audit(
    event: str,
    user: str,
    tenant_id: str,
    command_id: str | None,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    try:
        log_event(
            user=user,
            tenant_id=tenant_id,
            action=event,
            resource=command_id or "command_palette",
            details=details or {},
            outcome=outcome,
        )
    except Exception as exc:
        logger.error("command_palette audit failure: %s", exc)


# ---------------------------------------------------------------------------
# Identity helpers — ALWAYS read from session, never from UI
# ---------------------------------------------------------------------------

def _get_identity() -> tuple[str, str, str, set[str]]:
    """Return (user, tenant_id, role, permissions) from session state.

    Raises RuntimeError if the session is not resolved.
    """
    user = st.session_state.get("user")
    tenant_id = st.session_state.get("tenant_id")
    role = st.session_state.get("role", "viewer")
    permissions = set(st.session_state.get("permissions", set()))

    if not user or not tenant_id:
        raise RuntimeError(
            "Command palette: session identity not resolved. "
            "Call enforce_page_auth() before render_command_palette()."
        )
    return user, tenant_id, role, permissions


def _build_action_service(user: str, tenant_id: str, role: str, permissions: set[str]) -> ActionService:
    """Construct ActionService from session-resolved identity and cached services."""
    policy = st.session_state.get("_policy_engine")
    execution = st.session_state.get("_execution_svc")
    environment = st.session_state.get("environment", "unknown")
    return ActionService(
        user=user,
        tenant_id=tenant_id,
        permissions=permissions,
        role=role,
        environment=environment,
        policy=policy,
        execution=execution,
    )


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def _dispatch(
    command: CommandDefinition,
    validated_params: dict[str, str],
    user: str,
    tenant_id: str,
    role: str,
    permissions: set[str],
) -> dict[str, Any]:
    """Execute the command through ActionService and return a result dict.

    Never raises — all exceptions are caught and returned as error results.
    Idempotency: caller must check _K_SUBMITTED before calling.
    """
    svc = _build_action_service(user, tenant_id, role, permissions)

    target_value = validated_params.get("target_value", "")
    target_type = validated_params.get("target_type", "unknown")
    reason = validated_params.get("reason", "")
    asset_class = validated_params.get("asset_class", "unknown")
    severity = validated_params.get("severity", "unknown")

    _audit(
        "command_submitted",
        user, tenant_id,
        command_id=command.id,
        outcome="pending",
        details={"target_type": target_type, "command": command.id},
    )

    try:
        outcome: ActionOutcome = svc.request_action(
            action=command.action_type,
            target_type=target_type,
            target_value=target_value,
            reason=reason,
            asset_class=asset_class,
            severity=severity,
        )
    except AccessDeniedError as exc:
        _audit("command_result", user, tenant_id, command.id, "denied",
               {"error": str(exc)})
        return {"status": "DENIED_BY_POLICY", "message": str(exc)}
    except ActionError as exc:
        _audit("command_result", user, tenant_id, command.id, "failure",
               {"error": str(exc)})
        return {"status": "EXECUTION_ERROR", "message": str(exc)}
    except Exception as exc:
        logger.exception("Unexpected error in command dispatch")
        _audit("command_result", user, tenant_id, command.id, "failure",
               {"error": "unexpected error"})
        return {"status": "EXECUTION_ERROR", "message": "An unexpected error occurred."}

    if outcome.status == "pending_approval":
        _audit("command_result", user, tenant_id, command.id, "queued",
               {"request_id": outcome.request_id})
        return {
            "status": "QUEUED_FOR_APPROVAL",
            "request_id": outcome.request_id,
            "message": f"Action queued for approval. Request ID: {outcome.request_id}",
            "policy_reason": outcome.policy_reason,
        }

    _audit("command_result", user, tenant_id, command.id, "success",
           {"vendor": getattr(outcome.result, "vendor", None)})
    return {
        "status": "SUCCESS",
        "message": "Action executed successfully.",
        "vendor": getattr(outcome.result, "vendor", None),
        "playbook_run_id": getattr(outcome.result, "playbook_run_id", None),
        "policy_reason": outcome.policy_reason,
    }


# ---------------------------------------------------------------------------
# UI — Search step
# ---------------------------------------------------------------------------

def _render_search(commands: list[CommandDefinition]) -> None:
    st.markdown("#### SOC Command Mode")
    st.caption("Type to search commands. Select one to continue.")

    query = st.text_input(
        "Search commands",
        value=st.session_state.get(_K_QUERY, ""),
        placeholder="enrich / block / isolate…",
        key="cp_search_input",
        label_visibility="collapsed",
    )
    st.session_state[_K_QUERY] = query

    results = fuzzy_search(query, commands)

    if not results:
        st.info("No commands match your search or your role does not permit them.")
        return

    for cmd in results:
        icon = "🔴" if cmd.is_destructive else ("🟡" if cmd.requires_confirmation else "🟢")
        label = f"{icon} **{cmd.display_name}** — {cmd.description}"
        if st.button(label, key=f"cp_select_{cmd.id}", use_container_width=True):
            st.session_state[_K_CMD_ID] = cmd.id
            st.session_state[_K_STEP] = "params"
            st.session_state[_K_ERROR] = None
            st.session_state[_K_SUBMITTED] = False
            user, tenant_id, _, _ = _get_identity()
            _audit("command_selected", user, tenant_id, cmd.id, "success")
            st.rerun()


# ---------------------------------------------------------------------------
# UI — Parameter collection step
# ---------------------------------------------------------------------------

def _render_params(command: CommandDefinition) -> None:
    icon = "🔴" if command.is_destructive else "🟡"
    st.markdown(f"#### {icon} {command.display_name}")
    st.caption(command.description)

    if command.is_destructive:
        st.warning("This is a destructive action. Review parameters carefully before submitting.")

    if st.session_state.get(_K_ERROR):
        st.error(st.session_state[_K_ERROR])

    collected: dict[str, str] = {}

    with st.form(key="cp_params_form", clear_on_submit=False):
        for schema in command.parameters:
            if schema.param_type == "enum":
                options = list(schema.enum_options)
                default_idx = 0
                current = st.session_state.get(_K_PARAMS, {}).get(schema.name, "")
                if current in options:
                    default_idx = options.index(current)
                val = st.selectbox(
                    schema.label,
                    options=options,
                    index=default_idx,
                    help=schema.help_text or None,
                    key=f"cp_param_{schema.name}",
                )
            else:
                # Auto-detect IOC type hint for target_value
                hint = ""
                if schema.name == "target_value":
                    raw = st.session_state.get("cp_param_target_value", "")
                    detected = detect_ioc_type(raw) if raw else None
                    hint = f" (detected: {detected})" if detected else ""

                val = st.text_input(
                    schema.label + hint,
                    value=st.session_state.get(_K_PARAMS, {}).get(schema.name, ""),
                    placeholder=schema.placeholder,
                    help=schema.help_text or None,
                    key=f"cp_param_{schema.name}",
                )
            collected[schema.name] = val

        col1, col2 = st.columns([1, 1])
        submitted = col1.form_submit_button("Continue →", use_container_width=True)
        cancelled = col2.form_submit_button("← Back", use_container_width=True)

    if cancelled:
        st.session_state[_K_STEP] = "search"
        st.session_state[_K_ERROR] = None
        st.rerun()

    if submitted:
        try:
            validated = validate_all_params(collected, command)
        except ValidationError as exc:
            st.session_state[_K_ERROR] = f"Validation error — {exc.param_name}: {exc.message}"
            st.rerun()
            return

        st.session_state[_K_PARAMS] = validated
        st.session_state[_K_ERROR] = None

        if command.requires_confirmation:
            st.session_state[_K_STEP] = "confirm"
        else:
            st.session_state[_K_STEP] = "execute"
        st.rerun()


# ---------------------------------------------------------------------------
# UI — Confirmation step
# ---------------------------------------------------------------------------

def _render_confirm(command: CommandDefinition) -> None:
    st.markdown(f"#### ⚠️ Confirm: {command.display_name}")
    st.warning("Review the parameters below before executing this action.")

    params = st.session_state.get(_K_PARAMS, {})
    for k, v in params.items():
        if v:
            st.markdown(f"- **{k}**: `{v}`")

    col1, col2 = st.columns([1, 1])
    if col1.button("✅ Confirm & Execute", use_container_width=True, type="primary"):
        st.session_state[_K_STEP] = "execute"
        st.rerun()
    if col2.button("❌ Cancel", use_container_width=True):
        _reset_palette()
        st.rerun()


# ---------------------------------------------------------------------------
# UI — Execute step (dispatch + show result)
# ---------------------------------------------------------------------------

def _render_execute(command: CommandDefinition) -> None:
    # Idempotency guard — only dispatch once per submission
    if st.session_state.get(_K_SUBMITTED):
        _render_result()
        return

    st.session_state[_K_SUBMITTED] = True

    user, tenant_id, role, permissions = _get_identity()
    validated_params = st.session_state.get(_K_PARAMS, {})

    with st.spinner(f"Executing {command.display_name}…"):
        result = _dispatch(command, validated_params, user, tenant_id, role, permissions)

    st.session_state[_K_RESULT] = result
    st.session_state[_K_STEP] = "result"
    st.rerun()


# ---------------------------------------------------------------------------
# UI — Result display
# ---------------------------------------------------------------------------

def _render_result() -> None:
    result = st.session_state.get(_K_RESULT, {})
    status = result.get("status", "UNKNOWN")
    message = result.get("message", "")

    _STATUS_CONFIG = {
        "SUCCESS":             ("✅", "success"),
        "QUEUED_FOR_APPROVAL": ("🕐", "info"),
        "DENIED_BY_POLICY":    ("🚫", "warning"),
        "VALIDATION_ERROR":    ("⚠️", "warning"),
        "EXECUTION_ERROR":     ("❌", "error"),
    }
    icon, level = _STATUS_CONFIG.get(status, ("ℹ️", "info"))

    st.markdown(f"#### {icon} {status.replace('_', ' ').title()}")

    if level == "success":
        st.success(message)
    elif level == "info":
        st.info(message)
    elif level == "warning":
        st.warning(message)
    else:
        st.error(message)

    if status == "QUEUED_FOR_APPROVAL":
        rid = result.get("request_id")
        if rid:
            st.code(f"Request ID: {rid}", language=None)
        st.caption("Navigate to the Approval Queue to review this request.")

    if status == "SUCCESS":
        vendor = result.get("vendor")
        run_id = result.get("playbook_run_id")
        if vendor:
            st.caption(f"Vendor: `{vendor}`")
        if run_id:
            st.caption(f"Playbook run ID: `{run_id}`")

    if st.button("Close", key="cp_close_result", use_container_width=True):
        _reset_palette()
        st.rerun()


# ---------------------------------------------------------------------------
# Sidebar trigger
# ---------------------------------------------------------------------------

def _render_sidebar_trigger(user: str, tenant_id: str) -> None:
    with st.sidebar:
        st.divider()
        if st.button("⌨️ Command Mode", key="cp_sidebar_trigger", use_container_width=True):
            _open_palette(user, tenant_id)
            st.rerun()


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def render_command_palette() -> None:
    """Render the SOC Command Palette.

    Call this once per page, after enforce_page_auth().
    It renders a sidebar trigger button and, when activated, a full-width
    command palette overlay.

    Identity is always sourced from session state — never from UI input.
    """
    _init_state()

    try:
        user, tenant_id, role, permissions = _get_identity()
    except RuntimeError as exc:
        logger.warning("command_palette: %s", exc)
        return

    _render_sidebar_trigger(user, tenant_id)

    if not st.session_state.get(_K_OPEN):
        return

    # Palette overlay
    st.divider()
    with st.container(border=True):
        # Close button always available
        if st.button("✕ Close Command Mode", key="cp_close_top"):
            _reset_palette()
            st.rerun()

        step = st.session_state.get(_K_STEP, "search")
        visible_commands = filter_commands(permissions, role)

        if step == "search":
            _render_search(visible_commands)

        elif step == "params":
            cmd_id = st.session_state.get(_K_CMD_ID)
            command = get_command(cmd_id) if cmd_id else None
            if command is None:
                st.error("Command not found. Please search again.")
                st.session_state[_K_STEP] = "search"
                st.rerun()
            else:
                _render_params(command)

        elif step == "confirm":
            cmd_id = st.session_state.get(_K_CMD_ID)
            command = get_command(cmd_id) if cmd_id else None
            if command is None:
                st.session_state[_K_STEP] = "search"
                st.rerun()
            else:
                _render_confirm(command)

        elif step in ("execute", "result"):
            cmd_id = st.session_state.get(_K_CMD_ID)
            command = get_command(cmd_id) if cmd_id else None
            if command is None:
                st.session_state[_K_STEP] = "search"
                st.rerun()
            elif step == "execute":
                _render_execute(command)
            else:
                _render_result()

    st.divider()
