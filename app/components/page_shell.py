from __future__ import annotations

"""Page shell — shared layout wrapper for all Skyview pages.

Provides a single call-site for authentication and the controls that must
appear consistently on every page:
  - enforce_page_auth (with optional role requirement)
  - debug toggle (sidebar)
  - Command Mode palette (sidebar trigger + overlay)

Usage pattern (every page):

    from app.components.page_shell import render_page_shell

    render_page_shell()                          # standard pages
    render_page_shell(required_role="engineer")  # role-gated pages

    # ... page-specific content below

Security contract:
  - enforce_page_auth() is ALWAYS called first, before any UI is rendered.
  - required_role is forwarded verbatim to enforce_page_auth() — never
    derived from UI input or session state by this module.
  - Identity fields (user, tenant_id, role, permissions) are read from
    st.session_state exclusively, as set by the auth layer.
  - render_command_palette() reads identity from session state and logs a
    warning + returns silently if the session is not resolved.
"""

from app.utils.debug import render_debug_toggle
from app.utils.page_guard import enforce_page_auth
from app.components.command_palette import render_command_palette


def render_page_shell(required_role: str | None = None) -> None:
    """Authenticate the session and render shared page controls.

    Args:
        required_role: Minimum role required to view this page (e.g. "engineer").
                       Pass None (default) to require only authentication.

    Call this once per page as the very first statement after imports.
    It is safe to call even if the user has no command permissions —
    the palette will render nothing visible in that case.
    """
    enforce_page_auth(required_role=required_role)
    render_debug_toggle()
    render_command_palette()
