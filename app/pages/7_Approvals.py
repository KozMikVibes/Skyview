from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

"""Approval Queue page — engineer/admin only.

Lists pending response action requests for the current tenant.
Engineers can approve, reject, or execute approved requests here.
"""

import streamlit as st

from app.components.freshness_banner import render_freshness_banner
from app.components.global_filters import render_global_filters
from app.components.page_shell import render_page_shell
from app.components.state_views import render_empty_state
from core.audit import log_page_access
from modules.approvals import render_approval_queue

render_page_shell(required_role="engineer")

render_freshness_banner()

log_page_access(
    user=st.session_state.get("user", "unknown"),
    tenant_id=st.session_state.get("tenant_id", "unknown"),
    page="approvals",
)

render_approval_queue()
