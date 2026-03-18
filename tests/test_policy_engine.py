from __future__ import annotations

"""Unit tests for PolicyEngine — rule evaluation, tenant isolation, IP classification.

Coverage:
  - deny pass (viewer containment, explicit deny rules)
  - approve pass (prod isolation, DC isolation, public IP block)
  - allow pass (lab isolation, hash block, enrich_ioc)
  - default deny (no rule matches)
  - tenant scoping (rule restricted to specific tenant)
  - IP classification helpers (private vs public)
  - from_config() factory
  - first-match-wins ordering within each tier
  - vendor/playbook override propagation
"""

import pytest

from core.policy_engine import (
    ActionContext,
    PolicyDecision,
    PolicyEngine,
    PolicyRule,
    _is_private_ip,
    _is_public_ip,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ctx(**kwargs) -> ActionContext:
    defaults = dict(
        tenant_id="tenant_a",
        user_email="analyst@test.com",
        user_role="analyst",
        action="enrich_ioc",
        target_type="ip",
        target_value="8.8.8.8",
        environment="prod",
        severity="high",
        asset_class="workstation",
    )
    defaults.update(kwargs)
    return ActionContext(**defaults)


def _engine(*rules: PolicyRule) -> PolicyEngine:
    return PolicyEngine(rules=list(rules))


# ---------------------------------------------------------------------------
# IP classification
# ---------------------------------------------------------------------------

def test_private_ip_rfc1918():
    assert _is_private_ip("192.168.1.1") is True
    assert _is_private_ip("10.0.0.1") is True
    assert _is_private_ip("172.16.0.1") is True


def test_public_ip_not_private():
    assert _is_public_ip("8.8.8.8") is True
    assert _is_public_ip("1.1.1.1") is True


def test_private_ip_not_public():
    assert _is_public_ip("192.168.1.1") is False
    assert _is_public_ip("10.0.0.1") is False


def test_loopback_not_public():
    assert _is_public_ip("127.0.0.1") is False


def test_invalid_ip_returns_false():
    assert _is_private_ip("not-an-ip") is False
    assert _is_public_ip("not-an-ip") is False


# ---------------------------------------------------------------------------
# Default deny (no rules match)
# ---------------------------------------------------------------------------

def test_default_deny_when_no_rules():
    engine = _engine()
    decision = engine.evaluate(_ctx())
    assert decision.allowed is False
    assert decision.matched_policy == "default_deny"


def test_default_deny_when_no_rule_matches():
    rule = PolicyRule(name="r", decision="allow", actions=["isolate_host"])
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(action="block_indicator"))
    assert decision.allowed is False
    assert decision.matched_policy == "default_deny"


# ---------------------------------------------------------------------------
# Deny pass
# ---------------------------------------------------------------------------

def test_deny_viewer_containment():
    engine = PolicyEngine()  # default rules
    decision = engine.evaluate(_ctx(user_role="viewer", action="block_indicator"))
    assert decision.allowed is False
    assert decision.matched_policy == "deny_viewer_containment"


def test_deny_viewer_isolate_host():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(user_role="viewer", action="isolate_host"))
    assert decision.allowed is False


def test_deny_rule_blocks_before_approve():
    deny = PolicyRule(name="deny_all", decision="deny", actions=["block_indicator"])
    approve = PolicyRule(name="approve_all", decision="approve", actions=["block_indicator"])
    engine = _engine(deny, approve)
    decision = engine.evaluate(_ctx(action="block_indicator"))
    assert decision.allowed is False
    assert decision.matched_policy == "deny_all"


def test_deny_rule_with_tenant_scope_only_matches_that_tenant():
    deny = PolicyRule(
        name="tenant_deny", decision="deny",
        tenant_ids=["tenant_b"], actions=["enrich_ioc"],
    )
    engine = _engine(deny)
    # tenant_a should not be denied
    decision_a = engine.evaluate(_ctx(tenant_id="tenant_a", action="enrich_ioc"))
    assert decision_a.matched_policy == "default_deny"  # no allow rule either
    # tenant_b should be denied
    decision_b = engine.evaluate(_ctx(tenant_id="tenant_b", action="enrich_ioc"))
    assert decision_b.allowed is False
    assert decision_b.matched_policy == "tenant_deny"


# ---------------------------------------------------------------------------
# Approve pass
# ---------------------------------------------------------------------------

def test_prod_isolation_requires_approval():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="isolate_host", environment="prod",
        user_role="engineer",
    ))
    assert decision.allowed is True
    assert decision.requires_approval is True
    assert decision.matched_policy == "prod_isolation_requires_approval"


def test_dc_isolation_requires_approval_regardless_of_env():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="isolate_host", environment="lab",
        asset_class="domain_controller", user_role="engineer",
    ))
    assert decision.allowed is True
    assert decision.requires_approval is True
    assert decision.matched_policy == "dc_isolation_requires_approval"


def test_public_ip_block_requires_approval():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="block_indicator", target_type="ip",
        target_value="8.8.8.8", user_role="engineer",
    ))
    assert decision.allowed is True
    assert decision.requires_approval is True
    assert decision.matched_policy == "public_ip_block_requires_approval"


def test_private_ip_block_does_not_trigger_public_ip_rule():
    """Private IP block should not match the public_ip_only approval rule."""
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="block_indicator", target_type="ip",
        target_value="192.168.1.100", user_role="engineer",
    ))
    # No matching allow rule for private IP block → default deny
    assert decision.matched_policy == "default_deny"


# ---------------------------------------------------------------------------
# Allow pass
# ---------------------------------------------------------------------------

def test_enrich_ioc_always_allowed():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(action="enrich_ioc", user_role="analyst"))
    assert decision.allowed is True
    assert decision.requires_approval is False
    assert decision.matched_policy == "enrich_ioc_allow"


def test_hash_block_allowed_immediately():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="block_indicator", target_type="hash",
        target_value="d41d8cd98f00b204e9800998ecf8427e",
        user_role="engineer",
    ))
    assert decision.allowed is True
    assert decision.requires_approval is False
    assert decision.matched_policy == "hash_block_allow"


def test_lab_isolation_allowed_immediately_for_non_dc():
    engine = PolicyEngine()
    decision = engine.evaluate(_ctx(
        action="isolate_host", environment="lab",
        asset_class="workstation", user_role="engineer",
    ))
    assert decision.allowed is True
    assert decision.requires_approval is False
    assert decision.matched_policy == "lab_isolation_allow"


# ---------------------------------------------------------------------------
# Vendor / playbook override propagation
# ---------------------------------------------------------------------------

def test_allow_rule_propagates_vendor_override():
    rule = PolicyRule(
        name="xdr_allow", decision="allow",
        actions=["enrich_ioc"], vendor_override="cortex_xdr",
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(action="enrich_ioc"))
    assert decision.selected_vendor == "cortex_xdr"


def test_approve_rule_propagates_playbook_override():
    rule = PolicyRule(
        name="custom_approve", decision="approve",
        actions=["isolate_host"], playbook_override="PB - Custom Isolation",
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(action="isolate_host"))
    assert decision.selected_playbook == "PB - Custom Isolation"


# ---------------------------------------------------------------------------
# from_config() factory
# ---------------------------------------------------------------------------

def test_from_config_builds_engine():
    config = [
        {"name": "allow_enrich", "decision": "allow", "actions": ["enrich_ioc"]},
    ]
    engine = PolicyEngine.from_config(config)
    decision = engine.evaluate(_ctx(action="enrich_ioc"))
    assert decision.allowed is True


def test_from_config_skips_invalid_rules():
    config = [
        {"name": "bad_rule", "decision": "allow", "unknown_field": True},
        {"name": "good_rule", "decision": "allow", "actions": ["enrich_ioc"]},
    ]
    # Should not raise — bad rule is skipped
    engine = PolicyEngine.from_config(config)
    decision = engine.evaluate(_ctx(action="enrich_ioc"))
    assert decision.allowed is True


# ---------------------------------------------------------------------------
# target_contains matching
# ---------------------------------------------------------------------------

def test_target_contains_matches_substring():
    rule = PolicyRule(
        name="block_internal", decision="deny",
        target_contains=["internal.corp"],
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(target_value="host.internal.corp"))
    assert decision.allowed is False


def test_target_contains_no_match():
    rule = PolicyRule(
        name="block_internal", decision="deny",
        target_contains=["internal.corp"],
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(target_value="external.example.com"))
    assert decision.matched_policy == "default_deny"


# ---------------------------------------------------------------------------
# Severity and asset_class matching
# ---------------------------------------------------------------------------

def test_severity_filter_matches():
    rule = PolicyRule(
        name="critical_approve", decision="approve",
        actions=["block_indicator"], severities=["critical"],
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(action="block_indicator", severity="critical"))
    assert decision.requires_approval is True


def test_severity_filter_no_match():
    rule = PolicyRule(
        name="critical_approve", decision="approve",
        actions=["block_indicator"], severities=["critical"],
    )
    engine = _engine(rule)
    decision = engine.evaluate(_ctx(action="block_indicator", severity="low"))
    assert decision.matched_policy == "default_deny"
