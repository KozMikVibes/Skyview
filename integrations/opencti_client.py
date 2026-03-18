from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from app.utils.config import OPENCTI_BASE_URL, OPENCTI_TOKEN, REQUEST_TIMEOUT, USE_MOCK_DATA, VERIFY_SSL
from integrations.mock_data import get_mock_indicators

logger = logging.getLogger(__name__)


def _resolve_tenant_creds(tenant_id: str) -> tuple[str, str]:
    """Resolve OpenCTI base_url and token for a given tenant.

    Lookup order:
      1. st.secrets["opencti"][tenant_id] (multi-tenant secrets block)
      2. Environment variables OPENCTI_BASE_URL / OPENCTI_TOKEN (fallback)
    """
    try:
        import streamlit as st
        tenant_block = st.secrets.get("opencti", {}).get(tenant_id)
        if tenant_block:
            return (
                str(tenant_block.get("base_url", OPENCTI_BASE_URL)).rstrip("/"),
                str(tenant_block.get("token", OPENCTI_TOKEN)),
            )
    except Exception:
        pass
    return OPENCTI_BASE_URL, OPENCTI_TOKEN


class OpenCTIClient:
    def __init__(self, tenant_id: str = "") -> None:
        self._tenant_id = tenant_id
        base_url, token = _resolve_tenant_creds(tenant_id) if tenant_id else (OPENCTI_BASE_URL, OPENCTI_TOKEN)
        self.base_url = base_url
        self.token = token
        self.timeout = REQUEST_TIMEOUT
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            }
        )

    @retry(wait=wait_exponential(min=1, max=8), stop=stop_after_attempt(3))
    def _post(self, query: str, variables: Dict[str, Any] | None = None) -> Dict[str, Any]:
        response = self.session.post(
            f"{self.base_url}/graphql",
            json={"query": query, "variables": variables or {}},
            timeout=self.timeout,
            verify=VERIFY_SSL,
        )
        response.raise_for_status()
        data = response.json()
        if "errors" in data:
            raise RuntimeError(f"OpenCTI GraphQL error: {data['errors']}")
        return data["data"]

    def get_indicators(self, first: int = 100) -> List[Dict[str, Any]]:
        if USE_MOCK_DATA or not self.base_url or not self.token:
            return get_mock_indicators()

        query = '''
        query Indicators($first: Int!) {
          indicators(first: $first) {
            edges {
              node {
                id
                name
                description
                pattern
                confidence
                x_opencti_score
                created_at
                updated_at
              }
            }
          }
        }
        '''
        data = self._post(query, {"first": first})
        return [edge["node"] for edge in data["indicators"]["edges"]]
