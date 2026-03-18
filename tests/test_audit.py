from __future__ import annotations

"""Unit tests for the audit logger.

Coverage:
  - log_event writes a valid JSON-lines record
  - all required fields are present
  - _sanitize_str strips newlines and carriage returns (log injection prevention)
  - error field is None when not provided
  - log_login, log_page_access, log_data_query, log_action convenience wrappers
  - OSError from the file sink is re-raised (never silently discarded)
  - timestamp is ISO 8601 UTC
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import core.audit as audit_module
from core.audit import (
    _sanitize_str,
    log_action,
    log_data_query,
    log_event,
    log_login,
    log_page_access,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def tmp_audit_log(tmp_path, monkeypatch):
    log_file = tmp_path / "audit.log"
    monkeypatch.setattr(audit_module, "_AUDIT_LOG_PATH", log_file)
    yield log_file


def _read_records(log_file: Path) -> list[dict]:
    return [json.loads(line) for line in log_file.read_text().strip().splitlines()]


# ---------------------------------------------------------------------------
# log_event — structure
# ---------------------------------------------------------------------------

def test_log_event_writes_json_record(tmp_audit_log):
    log_event(
        user="analyst@test.com",
        tenant_id="tenant_a",
        action="enrich_ioc",
        resource="8.8.8.8",
        details={"ioc_type": "ip"},
        outcome="success",
    )
    records = _read_records(tmp_audit_log)
    assert len(records) == 1
    r = records[0]
    assert r["user"] == "analyst@test.com"
    assert r["tenant_id"] == "tenant_a"
    assert r["action"] == "enrich_ioc"
    assert r["resource"] == "8.8.8.8"
    assert r["outcome"] == "success"
    assert r["error"] is None


def test_log_event_includes_timestamp(tmp_audit_log):
    log_event(user="u", tenant_id="t", action="a", resource="r")
    records = _read_records(tmp_audit_log)
    assert "timestamp" in records[0]
    # Should be parseable as ISO 8601
    from datetime import datetime
    datetime.fromisoformat(records[0]["timestamp"])


def test_log_event_error_field_populated(tmp_audit_log):
    log_event(
        user="u", tenant_id="t", action="a", resource="r",
        outcome="failure", error="something went wrong",
    )
    records = _read_records(tmp_audit_log)
    assert records[0]["error"] == "something went wrong"


def test_log_event_details_defaults_to_empty_dict(tmp_audit_log):
    log_event(user="u", tenant_id="t", action="a", resource="r")
    records = _read_records(tmp_audit_log)
    assert records[0]["details"] == {}


def test_log_event_appends_multiple_records(tmp_audit_log):
    log_event(user="u", tenant_id="t", action="a1", resource="r")
    log_event(user="u", tenant_id="t", action="a2", resource="r")
    records = _read_records(tmp_audit_log)
    assert len(records) == 2
    assert records[0]["action"] == "a1"
    assert records[1]["action"] == "a2"


# ---------------------------------------------------------------------------
# _sanitize_str — log injection prevention
# ---------------------------------------------------------------------------

def test_sanitize_strips_newline():
    assert "\n" not in _sanitize_str("value\ninjected")


def test_sanitize_strips_carriage_return():
    assert "\r" not in _sanitize_str("value\rinjected")


def test_sanitize_strips_crlf():
    result = _sanitize_str("value\r\nX-Injected: header")
    assert "\r" not in result
    assert "\n" not in result


def test_sanitize_empty_string():
    assert _sanitize_str("") == ""


def test_log_event_sanitizes_user_field(tmp_audit_log):
    log_event(user="evil\nuser", tenant_id="t", action="a", resource="r")
    records = _read_records(tmp_audit_log)
    assert "\n" not in records[0]["user"]


def test_log_event_sanitizes_resource_field(tmp_audit_log):
    log_event(user="u", tenant_id="t", action="a", resource="8.8.8.8\ninjected")
    records = _read_records(tmp_audit_log)
    assert "\n" not in records[0]["resource"]


# ---------------------------------------------------------------------------
# Sink failure is re-raised
# ---------------------------------------------------------------------------

def test_log_event_reraises_os_error():
    with patch("core.audit._write_to_file", side_effect=OSError("disk full")):
        with pytest.raises(OSError):
            log_event(user="u", tenant_id="t", action="a", resource="r")


# ---------------------------------------------------------------------------
# Convenience wrappers
# ---------------------------------------------------------------------------

def test_log_login_success(tmp_audit_log):
    log_login(user="u@test.com", tenant_id="t", outcome="success")
    records = _read_records(tmp_audit_log)
    assert records[0]["action"] == "login"
    assert records[0]["outcome"] == "success"
    assert records[0]["error"] is None


def test_log_login_failure_includes_reason(tmp_audit_log):
    log_login(user="u@test.com", tenant_id="t", outcome="failure", reason="bad password")
    records = _read_records(tmp_audit_log)
    assert records[0]["outcome"] == "failure"
    assert records[0]["error"] == "bad password"


def test_log_page_access(tmp_audit_log):
    log_page_access(user="u@test.com", tenant_id="t", page="Threat Intelligence")
    records = _read_records(tmp_audit_log)
    assert records[0]["action"] == "page_access"
    assert records[0]["resource"] == "Threat Intelligence"


def test_log_data_query(tmp_audit_log):
    log_data_query(user="u@test.com", tenant_id="t", source="opencti", filters={"severity": "high"})
    records = _read_records(tmp_audit_log)
    assert records[0]["action"] == "data_query"
    assert records[0]["details"]["filters"] == {"severity": "high"}


def test_log_action(tmp_audit_log):
    log_action(
        user="eng@test.com", tenant_id="t",
        action="block_indicator", resource="1.2.3.4",
        details={"target_type": "ip"}, outcome="success",
    )
    records = _read_records(tmp_audit_log)
    assert records[0]["action"] == "block_indicator"
    assert records[0]["details"]["target_type"] == "ip"
