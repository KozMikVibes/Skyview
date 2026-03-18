from __future__ import annotations

"""ActionService — the single gateway between the UI and the execution layer.

Pipeline for every action request:

    UI → ActionService.request_action()
           │
           ├─ 1. RBAC check (permissions_for_role)
           ├─ 2. PolicyEngine.evaluate(ActionContext)
           │       ├─ denied  → raise AccessDeniedError
           │       ├─ approve → ApprovalWorkflow.create_request() → return pending
           │       └─ allow   → ExecutionService.<action>(ExecutionContext)
           │                        └─ VendorRouter → VendorAdapter → ActionResult
           └─ 3. Audit log (before + after)

    UI → ActionService.execute_approved_request(request_id)
           │
           ├─ 1. RBAC: requires PERM_APPROVE_ACTIONS
           ├─ 2. Fetch + validate ApprovalRequest (must be approved, same tenant)
           ├─ 3. ExecutionService.<action>(ExecutionContext)
           ├─ 4. ApprovalWorkflow.mark_executed()
           └─ 5. Audit log

Tenant isolation:
    tenant_id is ALWAYS sourced from the authenticated session (constructor arg),
    never from UI input.  No method accepts tenant_id as a parameter.

Error hierarchy:
    ActionError          — base, safe to display in UI
    AccessDeniedError    — RBAC or policy denial
    ApprovalRequiredError — action is pending human approval (not an error per se)
"""

import logging
from dataclasses import dataclass
from typing import Any

from core import approval_workflow as aw
from core.audit import log_action
from core.execution_service import ExecutionContext, ExecutionError, ExecutionService
from core.permissions import PERM_APPROVE_ACTIONS, PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS
from core.policy_engine import ActionContext, PolicyEngine
from integrations.vendors.base import ActionResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ActionError(Exception):
    """Base exception — message is safe to display in the UI."""


class InputValidationError(ActionError):
    """Raised when target_value fails format validation."""


class AccessDeniedError(ActionError):
    """RBAC or policy denial."""


class ApprovalRequiredError(ActionError):
    """Action has been queued for approval — not an error, but a state signal."""

    def __init__(self, message: str, request_id: str) -> None:
        super().__init__(message)
        self.request_id = request_id


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class ActionOutcome:
    """Returned by request_action() and execute_approved_request()."""
    status: str                          # "executed" | "pending_approval"
    result: ActionResult | None = None   # populated when status == "executed"
    request_id: str | None = None        # populated when status == "pending_approval"
    policy_reason: str = ""


# ---------------------------------------------------------------------------
# ActionService
# ---------------------------------------------------------------------------

class ActionService:
    """Orchestrates response actions with RBAC, policy, approval, and audit.

    Args:
        user:        Authenticated user identity (email).
        tenant_id:   Tenant from the authenticated session — never from UI input.
        permissions: Permission set derived from the user's role.
        policy:      PolicyEngine instance (injectable for testing).
        execution:   ExecutionService instance (injectable for testing).
    """

    def __init__(
        self,
        user: str,
        tenant_id: str,
        permissions: set[str] | frozenset[str],
        role: str = "viewer",
        environment: str = "unknown",
        policy: PolicyEngine | None = None,
        execution: ExecutionService | None = None,
    ) -> None:
        self._user = user
        self._tenant_id = tenant_id
        self._permissions = set(permissions)
        self._role = role
        self._environment = environment
        self._policy = policy or PolicyEngine()
        self._execution = execution or ExecutionService()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _require_permission(self, permission: str) -> None:
        if permission not in self._permissions:
            raise AccessDeniedError(
                f"Action not permitted. Required permission: {permission}"
            )

    def _build_action_context(
        self,
        action: str,
        target_type: str,
        target_value: str,
        asset_class: str = "unknown",
        severity: str = "unknown",
    ) -> ActionContext:
        return ActionContext(
            tenant_id=self._tenant_id,
            user_email=self._user,
            user_role=self._role,
            action=action,
            target_type=target_type,
            target_value=target_value,
            environment=self._environment,
            asset_class=asset_class,
            severity=severity,
        )

    def _build_execution_context(
        self,
        action: str,
        target_type: str,
        target_value: str,
        reason: str = "",
        asset_class: str = "unknown",
        vendor_override: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ExecutionContext:
        return ExecutionContext(
            tenant_id=self._tenant_id,
            requested_by=self._user,
            action=action,
            target_type=target_type,
            target_value=target_value,
            environment=self._environment,
            asset_class=asset_class,
            reason=reason,
            vendor_override=vendor_override,
            metadata=metadata,
        )

    def _dispatch_execution(
        self,
        action: str,
        exec_ctx: ExecutionContext,
        audit_details: dict[str, Any],
    ) -> ActionResult:
        """Run the execution and wrap with audit logging."""
        _VALID_ACTIONS = {"enrich_ioc", "block_indicator", "isolate_host"}
        if action not in _VALID_ACTIONS:
            raise ActionError(
                f"Unknown action {action!r}. Valid actions: {sorted(_VALID_ACTIONS)}"
            )
        log_action(
            user=self._user,
            tenant_id=self._tenant_id,
            action=action,
            resource=exec_ctx.target_value,
            details=audit_details,
            outcome="pending",
        )
        try:
            method = getattr(self._execution, action)
            result: ActionResult = method(exec_ctx)
            log_action(
                user=self._user,
                tenant_id=self._tenant_id,
                action=action,
                resource=exec_ctx.target_value,
                details={**audit_details, "vendor": result.vendor, "playbook_run_id": result.playbook_run_id},
                outcome="success",
            )
            return result
        except ExecutionError as exc:
            log_action(
                user=self._user,
                tenant_id=self._tenant_id,
                action=action,
                resource=exec_ctx.target_value,
                details=audit_details,
                outcome="failure",
                error=str(exc),
            )
            raise ActionError(str(exc)) from exc

    # ------------------------------------------------------------------
    # Primary entry point
    # ------------------------------------------------------------------

    def request_action(
        self,
        action: str,
        target_type: str,
        target_value: str,
        reason: str = "",
        asset_class: str = "unknown",
        severity: str = "unknown",
        metadata: dict[str, Any] | None = None,
    ) -> ActionOutcome:
        """Request an action.  Returns immediately with executed or pending_approval.

        Args:
            action:       "enrich_ioc" | "block_indicator" | "isolate_host"
            target_type:  "ip" | "domain" | "url" | "hash" | "hostname"
            target_value: The IOC value or hostname.
            reason:       Human-readable reason (required for isolate_host).
            asset_class:  "domain_controller" | "server" | "workstation" | "unknown"
            severity:     "critical" | "high" | "medium" | "low" | "unknown"
            metadata:     Optional extra context passed to the vendor adapter.

        Returns:
            ActionOutcome with status "executed" or "pending_approval".

        Raises:
            AccessDeniedError: RBAC or policy denial.
            ActionError:       Execution failure.
        """
        # 1. RBAC pre-check
        required_perm = PERM_RUN_HUNTS if action == "enrich_ioc" else PERM_EXECUTE_PLAYBOOKS
        self._require_permission(required_perm)

        # 2. Policy evaluation
        policy_ctx = self._build_action_context(
            action=action,
            target_type=target_type,
            target_value=target_value,
            asset_class=asset_class,
            severity=severity,
        )
        decision = self._policy.evaluate(policy_ctx)

        if not decision.allowed:
            log_action(
                user=self._user,
                tenant_id=self._tenant_id,
                action=action,
                resource=target_value,
                details={"policy": decision.matched_policy, "reason": decision.reason},
                outcome="denied",
            )
            raise AccessDeniedError(decision.reason)

        # 3a. Approval required — queue and return pending
        if decision.requires_approval:
            req = aw.create_request(
                tenant_id=self._tenant_id,
                requested_by=self._user,
                action=action,
                target_type=target_type,
                target_value=target_value,
                environment=self._environment,
                asset_class=asset_class,
                severity=severity,
                policy_reason=decision.reason,
                matched_policy=decision.matched_policy,
                metadata=metadata,
            )
            log_action(
                user=self._user,
                tenant_id=self._tenant_id,
                action=action,
                resource=target_value,
                details={
                    "policy": decision.matched_policy,
                    "reason": decision.reason,
                    "request_id": req.request_id,
                },
                outcome="pending_approval",
            )
            return ActionOutcome(
                status="pending_approval",
                request_id=req.request_id,
                policy_reason=decision.reason,
            )

        # 3b. Allowed — execute immediately
        exec_ctx = self._build_execution_context(
            action=action,
            target_type=target_type,
            target_value=target_value,
            reason=reason,
            asset_class=asset_class,
            vendor_override=decision.selected_vendor,
            metadata=metadata,
        )
        result = self._dispatch_execution(
            action=action,
            exec_ctx=exec_ctx,
            audit_details={
                "policy": decision.matched_policy,
                "target_type": target_type,
                "reason": reason,
            },
        )
        return ActionOutcome(status="executed", result=result, policy_reason=decision.reason)

    # ------------------------------------------------------------------
    # Approval execution
    # ------------------------------------------------------------------

    def execute_approved_request(self, request_id: str) -> ActionOutcome:
        """Execute an already-approved action request.

        Requires PERM_APPROVE_ACTIONS (engineer+).
        The request must belong to the caller's tenant and be in "approved" state.

        Raises:
            AccessDeniedError: Caller lacks approve permission.
            ActionError:       Request not found, wrong state, or execution failure.
        """
        self._require_permission(PERM_APPROVE_ACTIONS)

        req = aw.get_request(request_id, self._tenant_id)
        if req is None:
            raise ActionError(f"Approval request {request_id!r} not found.")
        if req.status != "approved":
            raise ActionError(
                f"Request {request_id!r} cannot be executed — current status: {req.status!r}"
            )
        if req.requested_by == self._user:
            raise AccessDeniedError(
                "Four-eyes policy: you cannot execute your own approval request."
            )

        exec_ctx = self._build_execution_context(
            action=req.action,
            target_type=req.target_type,
            target_value=req.target_value,
            reason=req.resolution_note or "",
            asset_class=req.asset_class,
            metadata=req.metadata,
        )
        result = self._dispatch_execution(
            action=req.action,
            exec_ctx=exec_ctx,
            audit_details={
                "request_id": request_id,
                "approved_by": req.resolved_by,
                "target_type": req.target_type,
            },
        )
        aw.mark_executed(request_id, self._tenant_id)
        return ActionOutcome(status="executed", result=result, request_id=request_id)

    def reject_request(self, request_id: str, note: str = "") -> None:
        """Reject a pending approval request.

        Requires PERM_APPROVE_ACTIONS (engineer+).
        """
        self._require_permission(PERM_APPROVE_ACTIONS)
        try:
            aw.reject(request_id, self._tenant_id, approver=self._user, note=note)
        except ValueError as exc:
            raise ActionError(str(exc)) from exc
        log_action(
            user=self._user,
            tenant_id=self._tenant_id,
            action="reject_approval",
            resource=request_id,
            details={"note": note},
            outcome="success",
        )

    def approve_request(self, request_id: str, note: str = "") -> None:
        """Approve a pending request (does not execute — use execute_approved_request next).

        Requires PERM_APPROVE_ACTIONS (engineer+).
        """
        self._require_permission(PERM_APPROVE_ACTIONS)
        try:
            aw.approve(request_id, self._tenant_id, approver=self._user, note=note)
        except ValueError as exc:
            raise ActionError(str(exc)) from exc
        log_action(
            user=self._user,
            tenant_id=self._tenant_id,
            action="approve_request",
            resource=request_id,
            details={"note": note},
            outcome="success",
        )
