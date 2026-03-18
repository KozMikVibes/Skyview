from __future__ import annotations

"""Approval Workflow — human-in-the-loop gate for high-risk actions.

When the PolicyEngine returns requires_approval=True, the ActionService
creates an ApprovalRequest here instead of executing immediately.  An
engineer or admin then reviews and approves (or rejects) the request via
the Approvals UI.  Only after approval does the ExecutionService run the
action.

Storage (v1): JSONL file at data/approvals.jsonl.
  - Append-only writes.  Reads scan the full file and apply state transitions.
  - Replace with a database-backed store for production scale.
  - The file is NOT the audit log — audit.py records the authoritative trail.

State machine:
    pending → approved → executed
    pending → rejected
    pending → expired  (via expire_stale_requests)

Tenant isolation:
    All queries filter by tenant_id.  An approver can only see and act on
    requests belonging to their own tenant.  The caller (ActionService) is
    responsible for passing the correct tenant_id from the authenticated session.
"""

import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from filelock import FileLock, Timeout as FileLockTimeout
    _FILELOCK_AVAILABLE = True
except ImportError:
    _FILELOCK_AVAILABLE = False

logger = logging.getLogger(__name__)

_APPROVALS_PATH = Path(os.getenv("APPROVALS_LOG_PATH", "data/approvals.jsonl"))
_DEFAULT_TTL_HOURS = 24  # requests expire after this many hours if not acted on


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class ApprovalRequest:
    """Represents a single pending (or resolved) approval request."""

    __slots__ = (
        "request_id", "tenant_id", "requested_by", "action",
        "target_type", "target_value", "environment", "asset_class",
        "severity", "policy_reason", "matched_policy",
        "status", "created_at", "resolved_at", "resolved_by",
        "resolution_note", "metadata",
    )

    def __init__(
        self,
        request_id: str,
        tenant_id: str,
        requested_by: str,
        action: str,
        target_type: str,
        target_value: str,
        environment: str,
        asset_class: str,
        severity: str,
        policy_reason: str,
        matched_policy: str,
        status: str = "pending",
        created_at: str | None = None,
        resolved_at: str | None = None,
        resolved_by: str | None = None,
        resolution_note: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.request_id = request_id
        self.tenant_id = tenant_id
        self.requested_by = requested_by
        self.action = action
        self.target_type = target_type
        self.target_value = target_value
        self.environment = environment
        self.asset_class = asset_class
        self.severity = severity
        self.policy_reason = policy_reason
        self.matched_policy = matched_policy
        self.status = status
        self.created_at = created_at or datetime.now(timezone.utc).isoformat()
        self.resolved_at = resolved_at
        self.resolved_by = resolved_by
        self.resolution_note = resolution_note
        self.metadata = metadata or {}

    def to_dict(self) -> dict[str, Any]:
        return {s: getattr(self, s) for s in self.__slots__}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ApprovalRequest:
        return cls(**{k: d.get(k) for k in cls.__slots__})  # type: ignore[arg-type]

    def is_expired(self, ttl_hours: int = _DEFAULT_TTL_HOURS) -> bool:
        try:
            created = datetime.fromisoformat(self.created_at)
            return datetime.now(timezone.utc) > created + timedelta(hours=ttl_hours)
        except (ValueError, TypeError):
            return False


# ---------------------------------------------------------------------------
# Storage helpers
# ---------------------------------------------------------------------------

def _ensure_dir() -> None:
    _APPROVALS_PATH.parent.mkdir(parents=True, exist_ok=True)


def _append(record: dict[str, Any]) -> None:
    _ensure_dir()
    try:
        with _APPROVALS_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except OSError as exc:
        logger.error("APPROVAL STORE WRITE FAILURE: %s", exc)
        raise


def _read_all() -> list[dict[str, Any]]:
    """Read all records from the JSONL file."""
    if not _APPROVALS_PATH.exists():
        return []
    records: list[dict[str, Any]] = []
    try:
        with _APPROVALS_PATH.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        logger.warning("Skipping malformed approval record")
    except OSError as exc:
        logger.error("APPROVAL STORE READ FAILURE: %s", exc)
    return records


def _latest_state(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Collapse the append-only log into a map of request_id → latest record."""
    state: dict[str, dict[str, Any]] = {}
    for r in records:
        rid = r.get("request_id")
        if rid:
            state[rid] = r  # last write wins
    return state


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def create_request(
    tenant_id: str,
    requested_by: str,
    action: str,
    target_type: str,
    target_value: str,
    environment: str,
    asset_class: str,
    severity: str,
    policy_reason: str,
    matched_policy: str,
    metadata: dict[str, Any] | None = None,
) -> ApprovalRequest:
    """Create and persist a new pending approval request.

    Returns the created ApprovalRequest.
    """
    req = ApprovalRequest(
        request_id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        requested_by=requested_by,
        action=action,
        target_type=target_type,
        target_value=target_value,
        environment=environment,
        asset_class=asset_class,
        severity=severity,
        policy_reason=policy_reason,
        matched_policy=matched_policy,
        metadata=metadata or {},
    )
    _append(req.to_dict())
    logger.info(
        "approval:created request_id=%s tenant=%s action=%s target=%s",
        req.request_id, tenant_id, action, target_value,
    )
    return req


def list_requests(
    tenant_id: str,
    status_filter: str | None = None,
) -> list[ApprovalRequest]:
    """Return all approval requests for a tenant, optionally filtered by status.

    Tenant isolation: only records matching tenant_id are returned.
    """
    records = _read_all()
    state = _latest_state(records)
    results: list[ApprovalRequest] = []
    for record in state.values():
        if record.get("tenant_id") != tenant_id:
            continue
        if status_filter and record.get("status") != status_filter:
            continue
        results.append(ApprovalRequest.from_dict(record))
    # Sort: pending first, then by created_at descending
    results.sort(key=lambda r: (r.status != "pending", r.created_at), reverse=False)
    return results


def get_request(request_id: str, tenant_id: str) -> ApprovalRequest | None:
    """Fetch a single request by ID, scoped to tenant_id.

    Returns None if not found or if the request belongs to a different tenant.
    """
    records = _read_all()
    state = _latest_state(records)
    record = state.get(request_id)
    if not record:
        return None
    if record.get("tenant_id") != tenant_id:
        logger.warning(
            "approval:tenant_mismatch request_id=%s requested_tenant=%s actual_tenant=%s",
            request_id, tenant_id, record.get("tenant_id"),
        )
        return None
    return ApprovalRequest.from_dict(record)


def _lock() -> Any:
    """Return a FileLock for the approvals store, or a no-op context manager."""
    if _FILELOCK_AVAILABLE:
        lock_path = _APPROVALS_PATH.with_suffix(".lock")
        _ensure_dir()
        return FileLock(str(lock_path), timeout=10)

    import contextlib
    return contextlib.nullcontext()


def approve(
    request_id: str,
    tenant_id: str,
    approver: str,
    note: str = "",
) -> ApprovalRequest:
    """Approve a pending request.

    Raises ValueError if the request is not found, not pending, or belongs
    to a different tenant.
    """
    with _lock():
        req = get_request(request_id, tenant_id)
        if req is None:
            raise ValueError(f"Approval request {request_id!r} not found for tenant {tenant_id!r}")
        if req.status != "pending":
            raise ValueError(f"Request {request_id!r} is already {req.status!r}")

        req.status = "approved"
        req.resolved_at = datetime.now(timezone.utc).isoformat()
        req.resolved_by = approver
        req.resolution_note = note
        _append(req.to_dict())
    logger.info(
        "approval:approved request_id=%s tenant=%s approver=%s",
        request_id, tenant_id, approver,
    )
    return req


def reject(
    request_id: str,
    tenant_id: str,
    approver: str,
    note: str = "",
) -> ApprovalRequest:
    """Reject a pending request.

    Raises ValueError if the request is not found, not pending, or belongs
    to a different tenant.
    """
    with _lock():
        req = get_request(request_id, tenant_id)
        if req is None:
            raise ValueError(f"Approval request {request_id!r} not found for tenant {tenant_id!r}")
        if req.status != "pending":
            raise ValueError(f"Request {request_id!r} is already {req.status!r}")

        req.status = "rejected"
        req.resolved_at = datetime.now(timezone.utc).isoformat()
        req.resolved_by = approver
        req.resolution_note = note
        _append(req.to_dict())
    logger.info(
        "approval:rejected request_id=%s tenant=%s approver=%s",
        request_id, tenant_id, approver,
    )
    return req


def mark_executed(request_id: str, tenant_id: str) -> ApprovalRequest:
    """Mark an approved request as executed after the action completes."""
    with _lock():
        req = get_request(request_id, tenant_id)
        if req is None:
            raise ValueError(f"Approval request {request_id!r} not found for tenant {tenant_id!r}")
        if req.status != "approved":
            raise ValueError(f"Request {request_id!r} must be approved before marking executed (status={req.status!r})")

        req.status = "executed"
        req.resolved_at = datetime.now(timezone.utc).isoformat()
        _append(req.to_dict())
    return req


def expire_stale_requests(tenant_id: str, ttl_hours: int = _DEFAULT_TTL_HOURS) -> int:
    """Expire all pending requests older than ttl_hours for a tenant.

    Returns the number of requests expired.
    """
    pending = list_requests(tenant_id, status_filter="pending")
    expired_count = 0
    for req in pending:
        if req.is_expired(ttl_hours):
            req.status = "expired"
            req.resolved_at = datetime.now(timezone.utc).isoformat()
            req.resolution_note = f"Auto-expired after {ttl_hours}h"
            _append(req.to_dict())
            expired_count += 1
            logger.info("approval:expired request_id=%s tenant=%s", req.request_id, tenant_id)
    return expired_count
