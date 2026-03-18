from __future__ import annotations

"""Permissions and RBAC definitions — single source of truth.

Every other module that needs to check permissions imports from here.
Never duplicate these constants elsewhere.
"""

from typing import Final

# ---------------------------------------------------------------------------
# Permission strings
# ---------------------------------------------------------------------------
PERM_VIEW_DASHBOARD: Final = "view_dashboard"
PERM_RUN_HUNTS: Final = "run_hunts"
PERM_EXECUTE_PLAYBOOKS: Final = "execute_playbooks"
PERM_MANAGE_USERS: Final = "manage_users"
PERM_CONFIGURE_INTEGRATIONS: Final = "configure_integrations"
PERM_APPROVE_ACTIONS: Final = "approve_actions"  # engineer+

# ---------------------------------------------------------------------------
# Role → Permission mapping
# ---------------------------------------------------------------------------
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({PERM_VIEW_DASHBOARD}),
    "analyst": frozenset({PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS}),
    "engineer": frozenset({
        PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS,
        PERM_EXECUTE_PLAYBOOKS, PERM_CONFIGURE_INTEGRATIONS,
        PERM_APPROVE_ACTIONS,
    }),
    "admin": frozenset({
        PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS,
        PERM_EXECUTE_PLAYBOOKS, PERM_MANAGE_USERS,
        PERM_CONFIGURE_INTEGRATIONS, PERM_APPROVE_ACTIONS,
    }),
}

VALID_ROLES: frozenset[str] = frozenset(ROLE_PERMISSIONS.keys())


def permissions_for_role(role: str) -> frozenset[str]:
    """Return the permission set for a role.  Raises ValueError for unknown roles."""
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unknown role: '{role}'. Valid roles: {sorted(VALID_ROLES)}")
    return ROLE_PERMISSIONS[role]


def has_permission(permissions: set[str] | frozenset[str], permission: str) -> bool:
    """Return True if the permission set includes the given permission."""
    return permission in permissions
