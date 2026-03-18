from __future__ import annotations

import pytest
from unittest.mock import MagicMock, patch

from core.command_registry import filter_commands, fuzzy_search, get_command
from core.command_validation import ValidationError, validate_all_params
from core.permissions import (
    PERM_EXECUTE_PLAYBOOKS,
    PERM_RUN_HUNTS,
    PERM_VIEW_DASHBOARD,
)


@pytest.fixture
def analyst_perms():
    return {PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS}


@pytest.fixture
def engineer_perms():
    return {PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS, PERM_EXECUTE_PLAYBOOKS}


@pytest.fixture
def viewer_perms():
    return {PERM_VIEW_DASHBOARD}


def _make_mock_svc(outcome_status, **kwargs):
    from core.action_service import ActionOutcome
    mock_svc = MagicMock()
    if outcome_status == 'executed':
        mock_result = MagicMock()
        mock_result.vendor = kwargs.get('vendor', 'xsoar')
        mock_result.playbook_run_id = kwargs.get('playbook_run_id', 'run-abc-001')
        mock_svc.request_action.return_value = ActionOutcome(
            status='executed', result=mock_result, policy_reason='Allowed'
        )
    elif outcome_status == 'pending_approval':
        mock_svc.request_action.return_value = ActionOutcome(
            status='pending_approval',
            request_id=kwargs.get('request_id', 'req-xyz-999'),
            policy_reason='Requires approval',
        )
    elif outcome_status == 'denied':
        from core.action_service import AccessDeniedError
        mock_svc.request_action.side_effect = AccessDeniedError('Denied by policy')
    elif outcome_status == 'error':
        from core.action_service import ActionError
        mock_svc.request_action.side_effect = ActionError(kwargs.get('msg', 'Vendor unavailable'))
    return mock_svc


def test_dispatch_success_returns_success_status():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('executed', vendor='xsoar', playbook_run_id='run-001')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'analyst@test.com', 'tenant_a', 'analyst', {PERM_RUN_HUNTS})
    assert result['status'] == 'SUCCESS'


def test_dispatch_success_includes_vendor_and_run_id():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('executed', vendor='xsoar', playbook_run_id='run-001')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'analyst@test.com', 'tenant_a', 'analyst', {PERM_RUN_HUNTS})
    assert result['vendor'] == 'xsoar'
    assert result['playbook_run_id'] == 'run-001'


def test_dispatch_queued_returns_queued_status():
    from app.components.command_palette import _dispatch
    cmd = get_command('block_indicator')
    params = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('pending_approval', request_id='req-xyz-999')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_EXECUTE_PLAYBOOKS})
    assert result['status'] == 'QUEUED_FOR_APPROVAL'


def test_dispatch_queued_includes_request_id():
    from app.components.command_palette import _dispatch
    cmd = get_command('block_indicator')
    params = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('pending_approval', request_id='req-xyz-999')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_EXECUTE_PLAYBOOKS})
    assert result['request_id'] == 'req-xyz-999'


def test_dispatch_queued_message_contains_request_id():
    from app.components.command_palette import _dispatch
    cmd = get_command('block_indicator')
    params = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('pending_approval', request_id='req-xyz-999')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_EXECUTE_PLAYBOOKS})
    assert 'req-xyz-999' in result['message']


def test_dispatch_denied_returns_denied_status():
    from app.components.command_palette import _dispatch
    cmd = get_command('block_indicator')
    params = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'low'}
    mock_svc = _make_mock_svc('denied')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'analyst@test.com', 'tenant_a', 'analyst', set())
    assert result['status'] == 'DENIED_BY_POLICY'


def test_dispatch_denied_message_is_non_empty():
    from app.components.command_palette import _dispatch
    cmd = get_command('block_indicator')
    params = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'low'}
    mock_svc = _make_mock_svc('denied')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'analyst@test.com', 'tenant_a', 'analyst', set())
    assert result['message']


def test_dispatch_execution_error_returns_error_status():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'unknown'}
    mock_svc = _make_mock_svc('error', msg='Vendor unavailable')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_RUN_HUNTS})
    assert result['status'] == 'EXECUTION_ERROR'


def test_dispatch_execution_error_message_contains_vendor_error():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'unknown'}
    mock_svc = _make_mock_svc('error', msg='Vendor unavailable')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_RUN_HUNTS})
    assert 'Vendor unavailable' in result['message']


def test_dispatch_never_raises():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'unknown'}
    mock_svc = MagicMock()
    mock_svc.request_action.side_effect = RuntimeError('unexpected crash')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc):
        result = _dispatch(cmd, params, 'engineer@test.com', 'tenant_a', 'engineer', {PERM_RUN_HUNTS})
    assert result['status'] == 'EXECUTION_ERROR'


def test_filter_commands_partial_perms_only_shows_permitted(analyst_perms):
    visible = filter_commands(analyst_perms, 'analyst')
    ids = {c.id for c in visible}
    assert 'enrich_ioc' in ids
    assert 'block_indicator' not in ids
    assert 'isolate_host' not in ids


def test_filter_commands_empty_permissions_returns_empty():
    assert filter_commands(set(), 'analyst') == []


def test_filter_commands_viewer_role_returns_empty(viewer_perms):
    assert filter_commands(viewer_perms, 'viewer') == []


def test_filter_commands_engineer_sees_all(engineer_perms):
    ids = {c.id for c in filter_commands(engineer_perms, 'engineer')}
    assert {'enrich_ioc', 'block_indicator', 'isolate_host'}.issubset(ids)


def test_filter_commands_analyst_with_execute_perms_still_blocked_from_isolate():
    perms = {PERM_VIEW_DASHBOARD, PERM_RUN_HUNTS, PERM_EXECUTE_PLAYBOOKS}
    ids = {c.id for c in filter_commands(perms, 'analyst')}
    assert 'isolate_host' not in ids


def test_fuzzy_search_empty_query_returns_all(engineer_perms):
    commands = filter_commands(engineer_perms, 'engineer')
    assert fuzzy_search('', commands) == commands


def test_fuzzy_search_case_insensitive(engineer_perms):
    commands = filter_commands(engineer_perms, 'engineer')
    assert fuzzy_search('enrich', commands) == fuzzy_search('ENRICH', commands)


def test_fuzzy_search_no_match_returns_empty(engineer_perms):
    commands = filter_commands(engineer_perms, 'engineer')
    assert fuzzy_search('zzznomatch999', commands) == []


def test_fuzzy_search_matches_by_id(engineer_perms):
    commands = filter_commands(engineer_perms, 'engineer')
    results = fuzzy_search('isolate', commands)
    assert any(c.id == 'isolate_host' for c in results)


def test_fuzzy_search_matches_by_description(engineer_perms):
    commands = filter_commands(engineer_perms, 'engineer')
    assert len(fuzzy_search('playbook', commands)) > 0


def test_validate_all_params_invalid_enum_raises():
    cmd = get_command('enrich_ioc')
    raw = {'target_value': '8.8.8.8', 'target_type': 'ftp', 'severity': 'high'}
    with pytest.raises(ValidationError) as exc_info:
        validate_all_params(raw, cmd)
    assert exc_info.value.param_name == 'target_type'


def test_validate_all_params_invalid_hostname_raises():
    cmd = get_command('isolate_host')
    raw = {'target_value': 'not a valid hostname!!!', 'asset_class': 'workstation', 'severity': 'high', 'reason': 'Test'}
    with pytest.raises(ValidationError) as exc_info:
        validate_all_params(raw, cmd)
    assert exc_info.value.param_name == 'target_value'


def test_validate_all_params_valid_hostname_normalizes_to_upper():
    cmd = get_command('isolate_host')
    raw = {'target_value': 'workstation-042', 'asset_class': 'workstation', 'severity': 'high', 'reason': 'Suspected compromise'}
    result = validate_all_params(raw, cmd)
    assert result['target_value'] == 'WORKSTATION-042'


def test_validate_all_params_invalid_severity_enum_raises():
    cmd = get_command('block_indicator')
    raw = {'target_value': '1.2.3.4', 'target_type': 'ip', 'severity': 'extreme'}
    with pytest.raises(ValidationError) as exc_info:
        validate_all_params(raw, cmd)
    assert exc_info.value.param_name == 'severity'


def test_audit_called_on_palette_open():
    from app.components.command_palette import _open_palette
    with patch('app.components.command_palette.log_event') as mock_log, \
         patch('app.components.command_palette.st') as mock_st:
        mock_st.session_state = {}
        _open_palette('analyst@test.com', 'tenant_a')
    mock_log.assert_called_once()
    kw = mock_log.call_args.kwargs
    assert kw['action'] == 'command_palette_opened'
    assert kw['user'] == 'analyst@test.com'
    assert kw['tenant_id'] == 'tenant_a'
    assert kw['outcome'] == 'success'


def test_audit_called_on_dispatch_submission():
    from app.components.command_palette import _dispatch
    cmd = get_command('enrich_ioc')
    params = {'target_value': '8.8.8.8', 'target_type': 'ip', 'severity': 'high'}
    mock_svc = _make_mock_svc('executed')
    with patch('app.components.command_palette._build_action_service', return_value=mock_svc), \
         patch('app.components.command_palette.log_event') as mock_log:
        _dispatch(cmd, params, 'analyst@test.com', 'tenant_a', 'analyst', {PERM_RUN_HUNTS})
    actions_logged = [c.kwargs['action'] for c in mock_log.call_args_list]
    assert 'command_submitted' in actions_logged


def test_idempotency_guard_prevents_double_dispatch():
    from app.components.command_palette import _render_execute, _K_SUBMITTED
    cmd = get_command('enrich_ioc')
    with patch('app.components.command_palette.st') as mock_st, \
         patch('app.components.command_palette._dispatch') as mock_dispatch, \
         patch('app.components.command_palette._render_result'):
        mock_st.session_state = {_K_SUBMITTED: True}
        _render_execute(cmd)
    mock_dispatch.assert_not_called()


def test_idempotency_guard_allows_first_dispatch():
    from app.components.command_palette import _render_execute, _K_SUBMITTED
    cmd = get_command('enrich_ioc')
    fake_result = {'status': 'SUCCESS', 'message': 'ok', 'vendor': 'xsoar', 'playbook_run_id': 'r1'}
    with patch('app.components.command_palette.st') as mock_st, \
         patch('app.components.command_palette._dispatch', return_value=fake_result) as mock_dispatch, \
         patch('app.components.command_palette._get_identity', return_value=('u@t.com', 't_a', 'analyst', set())):
        state = {_K_SUBMITTED: False}
        mock_st.session_state = state
        mock_st.spinner.return_value.__enter__ = MagicMock(return_value=None)
        mock_st.spinner.return_value.__exit__ = MagicMock(return_value=False)
        _render_execute(cmd)
    mock_dispatch.assert_called_once()
