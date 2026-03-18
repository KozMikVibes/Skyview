from __future__ import annotations

"""Audit logger — append-only, structured, tenant-tagged.

Every security-relevant event in the platform MUST be recorded here before
the action is dispatched.  The log is the authoritative record of who did
what, when, and for which tenant.

Log format (JSON lines):
    {
        "timestamp": "2026-03-17T12:00:00Z",   # ISO 8601 UTC
        "user":      "analyst@clienta.com",
        "tenant_id": "tenant_a",
        "action":    "enrich_ioc",
        "resource":  "8.8.8.8",
        "details":   {"ioc_type": "ip", "playbook": "PB - IOC Enrichment"},
        "outcome":   "success" | "failure",
        "error":     null | "sanitized error message"
    }

Security rules enforced here:
  - Secrets, tokens, and API keys are NEVER written to the audit log.
  - Full indicator/incident payloads are NEVER written verbatim.
  - The `details` dict is caller-supplied; callers must not include secrets.
  - If the log sink fails, the failure is recorded to the application error
    log and a warning is raised — the event is NEVER silently discarded.
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Log sink configuration
# ---------------------------------------------------------------------------
# Default: write to a local file.  Override AUDIT_LOG_PATH in .env to point
# at a shared volume, syslog socket, or external SIEM ingest endpoint.
# In production, replace _write_to_file with _write_to_siem or similar.
_AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG_PATH", "data/audit.log"))


def _write_to_file(record: dict[str, Any]) -> None:
    """Append a JSON-lines record to the audit log file."""
    try:
        _AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except OSError as exc:
        # Log sink failure — record to application error log, never discard.
        logger.error(
            "AUDIT SINK FAILURE — event not persisted: %s | error: %s",
            record.get("action"),
            exc,
        )
        raise


def _sanitize_str(value: str) -> str:
    """Strip newline and carriage-return characters to prevent log injection."""
    return value.replace("\n", " ").replace("\r", " ") if value else value


def log_event(
    user: str,
    tenant_id: str,
    action: str,
    resource: str,
    details: dict[str, Any] | None = None,
    outcome: str = "success",
    error: str | None = None,
) -> None:
    """Write a structured audit event.

    Args:
        user:      Authenticated user identity (email or ID).
        tenant_id: Tenant the action belongs to.
        action:    Action type string (e.g. "enrich_ioc", "login", "page_access").
        resource:  The primary resource acted upon (e.g. IOC value, incident ID).
        details:   Optional dict of additional context.  Must NOT contain secrets.
        outcome:   "success" or "failure".
        error:     Sanitized error message when outcome is "failure".
    """
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": _sanitize_str(user),
        "tenant_id": _sanitize_str(tenant_id),
        "action": _sanitize_str(action),
        "resource": _sanitize_str(resource),
        "details": details or {},
        "outcome": _sanitize_str(outcome),
        "error": _sanitize_str(error) if error else None,
    }
    _write_to_file(record)


def log_login(user: str, tenant_id: str, outcome: str, reason: str | None = None) -> None:
    """Convenience wrapper for login events."""
    log_event(
        user=user,
        tenant_id=tenant_id,
        action="login",
        resource="auth",
        details={"reason": reason} if reason else {},
        outcome=outcome,
        error=reason if outcome == "failure" else None,
    )


def log_page_access(user: str, tenant_id: str, page: str) -> None:
    """Convenience wrapper for page access events."""
    log_event(
        user=user,
        tenant_id=tenant_id,
        action="page_access",
        resource=page,
    )


def log_data_query(
    user: str,
    tenant_id: str,
    source: str,
    filters: dict[str, Any] | None = None,
) -> None:
    """Convenience wrapper for data query events."""
    log_event(
        user=user,
        tenant_id=tenant_id,
        action="data_query",
        resource=source,
        details={"filters": filters or {}},
    )


def log_action(
    user: str,
    tenant_id: str,
    action: str,
    resource: str,
    details: dict[str, Any] | None = None,
    outcome: str = "success",
    error: str | None = None,
) -> None:
    """Convenience wrapper for analyst/engineer action events (playbook runs, blocks, etc.)."""
    log_event(
        user=user,
        tenant_id=tenant_id,
        action=action,
        resource=resource,
        details=details,
        outcome=outcome,
        error=error,
    )


def log_admin_action(
    user: str,
    tenant_id: str,
    action: str,
    target_resource: str,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
) -> None:
    """Convenience wrapper for admin panel actions (user management, config changes)."""
    log_event(
        user=user,
        tenant_id=tenant_id,
        action=f"admin:{action}",
        resource=target_resource,
        details={"before": before or {}, "after": after or {}},
    )
