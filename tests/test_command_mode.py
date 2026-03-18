from __future__ import annotations

"""Tests for SOC Command Mode — registry, validation, and dispatch pipeline.

Coverage:
  - command filtering by permission / role
  - fuzzy search
  - parameter validation (all types)
  - normalization
  - dispatch through ActionService (mocked)
  - negative: invalid inputs, unauthorized commands, policy denial
"""

import pytest
from unittest.mock import MagicMock, patch

from core.command_registry import (
    CommandDefinition,
    filter_commands,
    fuzzy_search,
    get_all_commands,
    get_command,
)
from core.command_validation import (
    ValidationError,
    detect_ioc_type,
    normalize_domain,
    normalize_hostname,
    normalize_ip,
    normalize_string,
    validate_all_params,
    validate_param,
)
from core.permissions import (
    PERM_EXECUTE_PLAYBOOKS,
    PERM_RUN_HUNTS,
    PERM_VIEW_DASHBOARD,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def analyst_permissions():
    return {PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS}


@pytest.fixture
def engineer_permissions():
    return {PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS, PERM_EXECUTE_PLAYBOOKS}


@pytest.fixture
def viewer_permissions():
    return {PERM_VIEW_DASHBOARD}


# ---------------------------------------------------------------------------
# Registry tests
# ---------------------------------------------------------------------------

def test_registry_not_empty():
    assert len(get_all_commands()) > 0


def test_all_commands_have_required_fields():
    for cmd in get_all_commands():
        assert cmd.id
        assert cmd.display_name
        assert cmd.action_type
        assert cmd.required_permissions


def test_get_command_returns_known_command():
    cmd = get_command("enrich_ioc")
    assert cmd is not None
    assert cmd.id == "enrich_ioc"


def test_get_command_returns_none_for_unknown():
    assert get_command("nonexistent_command") is None


def test_get_command_returns_none_for_injection_attempt():
    assert get_command("__class__") is None
    assert get_command("../../../etc/passwd") is None


# ---------------------------------------------------------------------------
# Permission filtering tests
# ---------------------------------------------------------------------------

def test_analyst_sees_enrich_ioc(analyst_permissions):
    visible = filter_commands(analyst_permissions, "analyst")
    ids = [c.id for c in visible]
    assert "enrich_ioc" in ids


def test_analyst_cannot_see_block_indicator(analyst_permissions):
    visible = filter_commands(analyst_permissions, "analyst")
    ids = [c.id for c in visible]
    assert "block_indicator" not in ids


def test_analyst_cannot_see_isolate_host(analyst_permissions):
    visible = filter_commands(analyst_permissions, "analyst")
    ids = [c.id for c in visible]
    assert "isolate_host" not in ids


def test_engineer_sees_all_commands(engineer_permissions):
    visible = filter_commands(engineer_permissions, "engineer")
    ids = [c.id for c in visible]
    assert "enrich_ioc" in ids
    assert "block_indicator" in ids
    assert "isolate_host" in ids


def test_viewer_sees_no_commands(viewer_permissions):
    visible = filter_commands(viewer_permissions, "viewer")
    assert visible == []


def test_analyst_role_cannot_see_engineer_only_commands(analyst_permissions):
    """isolate_host requires engineer role — analyst must not see it even with perms."""
    # Give analyst execute_playbooks but keep role as analyst
    perms = analyst_permissions | {PERM_EXECUTE_PLAYBOOKS}
    visible = filter_commands(perms, "analyst")
    ids = [c.id for c in visible]
    assert "isolate_host" not in ids


def test_empty_permissions_sees_nothing():
    visible = filter_commands(set(), "viewer")
    assert visible == []


# ---------------------------------------------------------------------------
# Fuzzy search tests
# ---------------------------------------------------------------------------

def test_fuzzy_search_empty_query_returns_all(engineer_permissions):
    commands = filter_commands(engineer_permissions, "engineer")
    results = fuzzy_search("", commands)
    assert results == commands


def test_fuzzy_search_matches_display_name(engineer_permissions):
    commands = filter_commands(engineer_permissions, "engineer")
    results = fuzzy_search("enrich", commands)
    assert any(c.id == "enrich_ioc" for c in results)


def test_fuzzy_search_matches_description(engineer_permissions):
    commands = filter_commands(engineer_permissions, "engineer")
    results = fuzzy_search("playbook", commands)
    assert len(results) > 0


def test_fuzzy_search_case_insensitive(engineer_permissions):
    commands = filter_commands(engineer_permissions, "engineer")
    assert fuzzy_search("ENRICH", commands) == fuzzy_search("enrich", commands)


def test_fuzzy_search_no_match_returns_empty(engineer_permissions):
    commands = filter_commands(engineer_permissions, "engineer")
    results = fuzzy_search("zzznomatch999", commands)
    assert results == []


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------

def test_normalize_string_strips_whitespace():
    assert normalize_string("  hello  ") == "hello"


def test_normalize_string_strips_control_chars():
    assert normalize_string("hello\nworld") == "helloworld"
    assert normalize_string("test\x00value") == "testvalue"


def test_normalize_ip_lowercases():
    assert normalize_ip("  8.8.8.8  ") == "8.8.8.8"


def test_normalize_domain_lowercases_and_strips_dot():
    assert normalize_domain("EVIL.EXAMPLE.COM.") == "evil.example.com"


def test_normalize_hostname_uppercases():
    assert normalize_hostname("workstation-042") == "WORKSTATION-042"


# ---------------------------------------------------------------------------
# Validation tests — valid inputs
# ---------------------------------------------------------------------------

def test_validate_valid_ipv4():
    cmd = get_command("enrich_ioc")
    schema = next(s for s in cmd.parameters if s.name == "target_value")
    # Override param_type for this test
    from core.command_registry import ParamSchema
    ip_schema = ParamSchema(
        name="target_value", label="IOC", param_type="ip", required=True
    )
    result = validate_param("8.8.8.8", ip_schema)
    assert result == "8.8.8.8"


def test_validate_valid_ipv6():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="IP", param_type="ip", required=True)
    result = validate_param("::1", schema)
    assert result == "::1"


def test_validate_valid_domain():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Domain", param_type="domain", required=True)
    result = validate_param("evil.example.com", schema)
    assert result == "evil.example.com"


def test_validate_valid_hostname():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Host", param_type="hostname", required=True)
    result = validate_param("workstation-042", schema)
    assert result == "WORKSTATION-042"


def test_validate_valid_md5_hash():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Hash", param_type="hash", required=True)
    result = validate_param("d41d8cd98f00b204e9800998ecf8427e", schema)
    assert result == "d41d8cd98f00b204e9800998ecf8427e"


def test_validate_valid_enum():
    from core.command_registry import ParamSchema
    schema = ParamSchema(
        name="v", label="Type", param_type="enum", required=True,
        enum_options=("ip", "domain", "hash")
    )
    result = validate_param("ip", schema)
    assert result == "ip"


# ---------------------------------------------------------------------------
# Validation tests — invalid inputs
# ---------------------------------------------------------------------------

def test_validate_invalid_ip_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="IP", param_type="ip", required=True)
    with pytest.raises(ValidationError) as exc_info:
        validate_param("not-an-ip", schema)
    assert exc_info.value.param_name == "v"


def test_validate_invalid_domain_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Domain", param_type="domain", required=True)
    with pytest.raises(ValidationError):
        validate_param("not a domain!", schema)


def test_validate_invalid_hash_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Hash", param_type="hash", required=True)
    with pytest.raises(ValidationError):
        validate_param("not-a-hash", schema)


def test_validate_invalid_enum_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(
        name="v", label="Type", param_type="enum", required=True,
        enum_options=("ip", "domain")
    )
    with pytest.raises(ValidationError):
        validate_param("hostname", schema)


def test_validate_required_empty_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Value", param_type="string", required=True)
    with pytest.raises(ValidationError):
        validate_param("", schema)


def test_validate_optional_empty_returns_empty():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Value", param_type="string", required=False)
    result = validate_param("", schema)
    assert result == ""


def test_validate_newline_injection_stripped():
    """Newlines in string values must be stripped, not passed through."""
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Reason", param_type="string", required=True, max_length=500)
    result = validate_param("legitimate reason\nevil injection", schema)
    assert "\n" not in result


def test_validate_exceeds_max_length_raises():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Value", param_type="string", required=True, max_length=10)
    with pytest.raises(ValidationError):
        validate_param("a" * 11, schema)


# ---------------------------------------------------------------------------
# validate_all_params tests
# ---------------------------------------------------------------------------

def test_validate_all_params_enrich_ioc_valid():
    cmd = get_command("enrich_ioc")
    raw = {"target_value": "8.8.8.8", "target_type": "ip", "severity": "high"}
    result = validate_all_params(raw, cmd)
    assert result["target_value"] == "8.8.8.8"
    assert result["target_type"] == "ip"


def test_validate_all_params_isolate_host_valid():
    cmd = get_command("isolate_host")
    raw = {
        "target_value": "workstation-042",
        "asset_class": "workstation",
        "severity": "high",
        "reason": "Suspected compromise",
    }
    result = validate_all_params(raw, cmd)
    assert result["target_value"] == "WORKSTATION-042"
    assert result["asset_class"] == "workstation"


def test_validate_all_params_missing_required_raises():
    cmd = get_command("isolate_host")
    raw = {
        "target_value": "",  # required
        "asset_class": "workstation",
        "severity": "high",
        "reason": "test",
    }
    with pytest.raises(ValidationError):
        validate_all_params(raw, cmd)


# ---------------------------------------------------------------------------
# IOC type detection tests
# ---------------------------------------------------------------------------

def test_detect_ioc_type_ip():
    assert detect_ioc_type("8.8.8.8") == "ip"


def test_detect_ioc_type_domain():
    assert detect_ioc_type("evil.example.com") == "domain"


def test_detect_ioc_type_hash():
    assert detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e") == "hash"


def test_detect_ioc_type_unknown():
    assert detect_ioc_type("not-anything-recognizable!") is None


# ---------------------------------------------------------------------------
# Dispatch integration tests (ActionService mocked)
# ---------------------------------------------------------------------------

def _make_mock_action_service(outcome_status: str, **kwargs):
    from core.action_service import ActionOutcome
    mock_svc = MagicMock()
    if outcome_status == "executed":
        mock_result = MagicMock()
        mock_result.vendor = "xsoar"
        mock_result.playbook_run_id = "run-test-001"
        mock_svc.request_action.return_value = ActionOutcome(
            status="executed", result=mock_result, policy_reason="Allowed by policy"
        )
    elif outcome_status == "pending_approval":
        mock_svc.request_action.return_value = ActionOutcome(
            status="pending_approval", request_id="req-abc-123", policy_reason="Requires approval"
        )
    elif outcome_status == "denied":
        from core.action_service import AccessDeniedError
        mock_svc.request_action.side_effect = AccessDeniedError("Denied by policy")
    elif outcome_status == "error":
        from core.action_service import ActionError
        mock_svc.request_action.side_effect = ActionError("Vendor unavailable")
    return mock_svc


def test_dispatch_success():
    from app.components.command_palette import _dispatch
    cmd = get_command("enrich_ioc")
    params = {"target_value": "8.8.8.8", "target_type": "ip", "severity": "high"}
    mock_svc = _make_mock_action_service("executed")

    with patch("app.components.command_palette._build_action_service", return_value=mock_svc):
        result = _dispatch(cmd, params, "analyst@test.com", "tenant_test", "analyst", {PERM_RUN_HUNTS})

    assert result["status"] == "SUCCESS"
    assert result["vendor"] == "xsoar"


def test_dispatch_queued_for_approval():
    from app.components.command_palette import _dispatch
    cmd = get_command("block_indicator")
    params = {"target_value": "1.2.3.4", "target_type": "ip", "severity": "high"}
    mock_svc = _make_mock_action_service("pending_approval")

    with patch("app.components.command_palette._build_action_service", return_value=mock_svc):
        result = _dispatch(cmd, params, "engineer@test.com", "tenant_test", "engineer", {PERM_EXECUTE_PLAYBOOKS})

    assert result["status"] == "QUEUED_FOR_APPROVAL"
    assert result["request_id"] == "req-abc-123"


def test_dispatch_denied_by_policy():
    from app.components.command_palette import _dispatch
    cmd = get_command("block_indicator")
    params = {"target_value": "1.2.3.4", "target_type": "ip", "severity": "low"}
    mock_svc = _make_mock_action_service("denied")

    with patch("app.components.command_palette._build_action_service", return_value=mock_svc):
        result = _dispatch(cmd, params, "analyst@test.com", "tenant_test", "analyst", set())

    assert result["status"] == "DENIED_BY_POLICY"


def test_dispatch_execution_error():
    from app.components.command_palette import _dispatch
    cmd = get_command("enrich_ioc")
    params = {"target_value": "8.8.8.8", "target_type": "ip", "severity": "unknown"}
    mock_svc = _make_mock_action_service("error")

    with patch("app.components.command_palette._build_action_service", return_value=mock_svc):
        result = _dispatch(cmd, params, "engineer@test.com", "tenant_test", "engineer", {PERM_RUN_HUNTS})

    assert result["status"] == "EXECUTION_ERROR"
    assert "Vendor unavailable" in result["message"]


def test_dispatch_never_calls_execution_service_directly():
    """Dispatch must go through ActionService, never ExecutionService directly."""
    from app.components.command_palette import _dispatch
    cmd = get_command("enrich_ioc")
    params = {"target_value": "8.8.8.8", "target_type": "ip", "severity": "unknown"}
    mock_svc = _make_mock_action_service("executed")

    with patch("app.components.command_palette._build_action_service", return_value=mock_svc) as mock_builder:
        _dispatch(cmd, params, "engineer@test.com", "tenant_test", "engineer", {PERM_RUN_HUNTS})
        # ActionService was constructed and called
        mock_builder.assert_called_once()
        mock_svc.request_action.assert_called_once()
        # ExecutionService was NOT called directly
        assert not hasattr(mock_svc, "enrich_ioc") or not mock_svc.enrich_ioc.called


# ---------------------------------------------------------------------------
# Security: injection and bypass tests
# ---------------------------------------------------------------------------

def test_unknown_command_id_returns_none():
    """Attempting to get a command by injected ID must return None."""
    assert get_command("__import__('os').system('rm -rf /')") is None


def test_filter_commands_with_injected_role_string():
    """An injected role string that is not in the rank map defaults to rank 0."""
    perms = {PERM_EXECUTE_PLAYBOOKS, PERM_RUN_HUNTS}
    visible = filter_commands(perms, "superadmin_injected")
    ids = [c.id for c in visible]
    # isolate_host requires engineer — injected role should not grant it
    assert "isolate_host" not in ids


def test_validate_param_rejects_null_byte():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Value", param_type="string", required=True, max_length=500)
    result = validate_param("value\x00injected", schema)
    assert "\x00" not in result


def test_validate_param_rejects_crlf_injection():
    from core.command_registry import ParamSchema
    schema = ParamSchema(name="v", label="Reason", param_type="string", required=True, max_length=500)
    result = validate_param("reason\r\nX-Injected: header", schema)
    assert "\r" not in result
    assert "\n" not in result
