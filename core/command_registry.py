from __future__ import annotations

"""Command Registry — centralized, metadata-driven command definitions.

Every command in SOC Command Mode is defined here.  The registry is the
single source of truth for:
  - what commands exist
  - what permissions they require
  - what parameters they accept
  - how they map to ActionService

Security contract:
  - Commands are NEVER executed directly from this module.
  - This module only defines metadata and parameter schemas.
  - All execution goes through ActionService.request_action().
  - Permission filtering happens at render time AND at dispatch time.
"""

from dataclasses import dataclass, field
from typing import Any, Literal

from core.permissions import (
    PERM_EXECUTE_PLAYBOOKS,
    PERM_RUN_HUNTS,
)

# ---------------------------------------------------------------------------
# Parameter schema types
# ---------------------------------------------------------------------------

ParamType = Literal["ip", "domain", "hostname", "hash", "string", "enum"]

VALID_TARGET_TYPES = frozenset({"ip", "domain", "url", "hash", "hostname"})
VALID_ASSET_CLASSES = frozenset({"domain_controller", "server", "workstation", "unknown"})
VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "unknown"})


@dataclass(frozen=True)
class ParamSchema:
    """Schema definition for a single command parameter."""
    name: str
    label: str
    param_type: ParamType
    required: bool = True
    placeholder: str = ""
    help_text: str = ""
    enum_options: tuple[str, ...] = field(default_factory=tuple)
    max_length: int = 253  # max valid hostname/domain length


@dataclass(frozen=True)
class CommandDefinition:
    """Full definition of a single SOC command.

    Fields:
        id:                   Unique stable identifier (snake_case).
        display_name:         Human-readable name shown in the palette.
        description:          One-line description shown in search results.
        category:             Grouping for display.
        required_permissions: ALL must be present in the user's permission set.
        required_role:        Optional minimum role (belt-and-suspenders).
        action_type:          Maps directly to ActionService.request_action(action=...).
        parameters:           Ordered list of parameter schemas.
        requires_confirmation: Show a confirmation dialog before dispatch.
        is_destructive:       Shown with a warning indicator in the UI.
    """
    id: str
    display_name: str
    description: str
    category: Literal["informational", "operational", "containment", "administrative"]
    required_permissions: tuple[str, ...]
    action_type: str
    parameters: tuple[ParamSchema, ...]
    requires_confirmation: bool = False
    is_destructive: bool = False
    required_role: str | None = None


# ---------------------------------------------------------------------------
# Command definitions
# ---------------------------------------------------------------------------

_REGISTRY: tuple[CommandDefinition, ...] = (

    CommandDefinition(
        id="enrich_ioc",
        display_name="Enrich IOC",
        description="Run enrichment playbook against an IP, domain, URL, or hash.",
        category="informational",
        required_permissions=(PERM_RUN_HUNTS,),
        action_type="enrich_ioc",
        parameters=(
            ParamSchema(
                name="target_value",
                label="IOC Value",
                param_type="string",
                required=True,
                placeholder="8.8.8.8 / evil.example.com / abc123...",
                help_text="IP address, domain, URL, or file hash.",
            ),
            ParamSchema(
                name="target_type",
                label="IOC Type",
                param_type="enum",
                required=True,
                enum_options=("ip", "domain", "url", "hash"),
                help_text="Select the type that matches the IOC value.",
            ),
            ParamSchema(
                name="severity",
                label="Severity",
                param_type="enum",
                required=False,
                enum_options=("critical", "high", "medium", "low", "unknown"),
                help_text="Severity context for policy evaluation.",
            ),
        ),
        requires_confirmation=False,
        is_destructive=False,
    ),

    CommandDefinition(
        id="block_indicator",
        display_name="Block Indicator",
        description="Block an IP, domain, URL, or file hash via the enforcement layer.",
        category="containment",
        required_permissions=(PERM_EXECUTE_PLAYBOOKS,),
        action_type="block_indicator",
        parameters=(
            ParamSchema(
                name="target_value",
                label="Indicator Value",
                param_type="string",
                required=True,
                placeholder="1.2.3.4 / malicious.example.com",
                help_text="The indicator to block.",
            ),
            ParamSchema(
                name="target_type",
                label="Indicator Type",
                param_type="enum",
                required=True,
                enum_options=("ip", "domain", "url", "hash"),
            ),
            ParamSchema(
                name="severity",
                label="Severity",
                param_type="enum",
                required=False,
                enum_options=("critical", "high", "medium", "low", "unknown"),
            ),
        ),
        requires_confirmation=True,
        is_destructive=True,
    ),

    CommandDefinition(
        id="isolate_host",
        display_name="Isolate Host",
        description="Network-isolate a host. Requires approval in production environments.",
        category="containment",
        required_permissions=(PERM_EXECUTE_PLAYBOOKS,),
        required_role="engineer",
        action_type="isolate_host",
        parameters=(
            ParamSchema(
                name="target_value",
                label="Hostname",
                param_type="hostname",
                required=True,
                placeholder="WORKSTATION-042",
                help_text="The hostname to isolate.",
                max_length=253,
            ),
            ParamSchema(
                name="asset_class",
                label="Asset Class",
                param_type="enum",
                required=True,
                enum_options=("workstation", "server", "domain_controller", "unknown"),
                help_text="Asset class affects approval policy.",
            ),
            ParamSchema(
                name="severity",
                label="Severity",
                param_type="enum",
                required=False,
                enum_options=("critical", "high", "medium", "low", "unknown"),
            ),
            ParamSchema(
                name="reason",
                label="Reason",
                param_type="string",
                required=True,
                placeholder="Suspected compromise — lateral movement detected",
                help_text="Justification for isolation. Required for audit.",
                max_length=500,
            ),
        ),
        requires_confirmation=True,
        is_destructive=True,
    ),
)

# ---------------------------------------------------------------------------
# Registry access
# ---------------------------------------------------------------------------

_REGISTRY_BY_ID: dict[str, CommandDefinition] = {cmd.id: cmd for cmd in _REGISTRY}


def get_all_commands() -> tuple[CommandDefinition, ...]:
    """Return all registered commands."""
    return _REGISTRY


def get_command(command_id: str) -> CommandDefinition | None:
    """Return a command by ID, or None if not found."""
    return _REGISTRY_BY_ID.get(command_id)


def filter_commands(
    permissions: set[str] | frozenset[str],
    role: str,
) -> list[CommandDefinition]:
    """Return commands the user is permitted to see.

    A command is visible if ALL required_permissions are present in the
    user's permission set AND the user's role meets required_role (if set).

    This is a display-time filter only.  Dispatch-time enforcement is
    handled independently by ActionService.
    """
    _ROLE_RANK = {"viewer": 0, "analyst": 1, "engineer": 2, "admin": 3}
    user_rank = _ROLE_RANK.get(role, 0)

    visible: list[CommandDefinition] = []
    for cmd in _REGISTRY:
        if not all(p in permissions for p in cmd.required_permissions):
            continue
        if cmd.required_role is not None:
            if user_rank < _ROLE_RANK.get(cmd.required_role, 99):
                continue
        visible.append(cmd)
    return visible


def fuzzy_search(
    query: str,
    commands: list[CommandDefinition],
) -> list[CommandDefinition]:
    """Return commands whose display_name or description contains the query.

    Case-insensitive substring match.  For production, replace with
    rapidfuzz or similar for true fuzzy matching.
    """
    if not query.strip():
        return commands
    q = query.strip().lower()
    return [
        cmd for cmd in commands
        if q in cmd.display_name.lower() or q in cmd.description.lower() or q in cmd.id.lower()
    ]
