from __future__ import annotations

"""Policy Engine — evaluates every action request before execution.

WHY POLICY MUST SIT BEFORE EXECUTION:
  Execution is irreversible.  Blocking an IP, isolating a host, or running a
  playbook cannot be undone instantly.  The policy engine is the last
  programmatic gate before an action reaches the vendor layer.  It answers
  three questions:
    1. Is this action allowed at all?
    2. Does it require a human approval step first?
    3. Should it be routed to a specific vendor or playbook?

  Without this layer, RBAC alone is insufficient — a user with execute_playbooks
  permission could isolate a production domain controller without any review.
  Policy adds context-aware rules on top of role-based rules.

EVALUATION ORDER (first match wins):
  1. Deny rules  — hard stops, no override possible
  2. Approval rules — action is queued for human review
  3. Allow rules — action executes immediately
  4. Default — deny if no rule matches (fail-closed)

TENANT ISOLATION:
  PolicyRule.tenant_ids restricts a rule to specific tenants.  An empty list
  means the rule applies to all tenants.  Rules are never shared across tenants
  unless explicitly configured with tenant_ids=[].
"""

import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ActionContext:
    """All context available at the time an action is requested.

    The policy engine evaluates this context against the rule set.
    """
    tenant_id: str
    user_email: str
    user_role: str
    action: str                    # "enrich_ioc" | "block_indicator" | "isolate_host"
    target_type: str               # "ip" | "domain" | "url" | "hash" | "hostname"
    target_value: str
    environment: str = "unknown"   # "prod" | "staging" | "lab" | "unknown"
    severity: str = "unknown"      # "critical" | "high" | "medium" | "low" | "unknown"
    asset_class: str = "unknown"   # "domain_controller" | "server" | "workstation" | "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyDecision:
    """Result of policy evaluation."""
    allowed: bool
    requires_approval: bool
    reason: str
    matched_policy: str
    selected_vendor: str | None = None    # override from policy
    selected_playbook: str | None = None  # override from policy


@dataclass
class PolicyRule:
    """A single policy rule.

    All list fields are OR-matched (any value in the list triggers the rule).
    Empty list means "match any".
    """
    name: str
    decision: str                          # "deny" | "approve" | "allow"
    tenant_ids: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    target_types: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    environments: list[str] = field(default_factory=list)
    asset_classes: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    private_ip_only: bool = False
    public_ip_only: bool = False
    target_contains: list[str] = field(default_factory=list)
    reason: str = ""
    vendor_override: str | None = None
    playbook_override: str | None = None


# ---------------------------------------------------------------------------
# Built-in default rules
# These are the baseline rules loaded when no secrets-based config is present.
# In production, rules are loaded from st.secrets["policy_engine"]["rules"].
# ---------------------------------------------------------------------------
_DEFAULT_RULES: list[PolicyRule] = [
    # 1. Deny viewers from any containment action
    PolicyRule(
        name="deny_viewer_containment",
        decision="deny",
        roles=["viewer"],
        actions=["block_indicator", "isolate_host"],
        reason="Viewers are not permitted to execute containment actions.",
    ),
    # 2. Production host isolation requires approval
    PolicyRule(
        name="prod_isolation_requires_approval",
        decision="approve",
        actions=["isolate_host"],
        environments=["prod"],
        reason="Host isolation in production requires engineer approval.",
    ),
    # 3. Domain controller isolation always requires approval
    PolicyRule(
        name="dc_isolation_requires_approval",
        decision="approve",
        actions=["isolate_host"],
        asset_classes=["domain_controller"],
        reason="Domain controller isolation requires approval regardless of environment.",
    ),
    # 4. Public IP blocking requires approval
    PolicyRule(
        name="public_ip_block_requires_approval",
        decision="approve",
        actions=["block_indicator"],
        target_types=["ip"],
        public_ip_only=True,
        reason="Blocking a public IP requires approval to prevent unintended outages.",
    ),
    # 5. Lab host isolation allowed immediately
    PolicyRule(
        name="lab_isolation_allow",
        decision="allow",
        actions=["isolate_host"],
        environments=["lab"],
        reason="Lab host isolation is pre-approved.",
    ),
    # 6. Hash blocking allowed immediately
    PolicyRule(
        name="hash_block_allow",
        decision="allow",
        actions=["block_indicator"],
        target_types=["hash"],
        reason="File hash blocking is pre-approved — low blast radius.",
    ),
    # 7. IOC enrichment is read-only — always allowed for analyst+
    PolicyRule(
        name="enrich_ioc_allow",
        decision="allow",
        actions=["enrich_ioc"],
        reason="IOC enrichment is pre-approved for analyst+.",
    ),
]


# ---------------------------------------------------------------------------
# IP classification helpers
# ---------------------------------------------------------------------------

def _is_private_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def _is_public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
        return not addr.is_private and not addr.is_loopback and not addr.is_reserved
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Rule matching
# ---------------------------------------------------------------------------

def _matches(rule: PolicyRule, ctx: ActionContext) -> bool:
    """Return True if the rule matches the given ActionContext."""

    def _list_match(rule_list: list[str], value: str) -> bool:
        return not rule_list or value in rule_list

    # Tenant scope
    if rule.tenant_ids and ctx.tenant_id not in rule.tenant_ids:
        return False

    if not _list_match(rule.actions, ctx.action):
        return False
    if not _list_match(rule.target_types, ctx.target_type):
        return False
    if not _list_match(rule.roles, ctx.user_role):
        return False
    if not _list_match(rule.environments, ctx.environment):
        return False
    if not _list_match(rule.asset_classes, ctx.asset_class):
        return False
    if not _list_match(rule.severities, ctx.severity):
        return False

    # IP-specific matchers
    if rule.private_ip_only and not _is_private_ip(ctx.target_value):
        return False
    if rule.public_ip_only and not _is_public_ip(ctx.target_value):
        return False

    # Substring matchers
    if rule.target_contains:
        if not any(s in ctx.target_value for s in rule.target_contains):
            return False

    return True


# ---------------------------------------------------------------------------
# Policy Engine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Evaluates ActionContext against an ordered rule set.

    Rules are evaluated in priority order: deny → approve → allow.
    The first matching rule in each tier wins.  If no rule matches, the
    default decision is DENY (fail-closed).

    Args:
        rules: Ordered list of PolicyRule objects.  Pass None to use defaults.
    """

    def __init__(self, rules: list[PolicyRule] | None = None) -> None:
        self._rules = rules if rules is not None else list(_DEFAULT_RULES)

    @classmethod
    def from_config(cls, rules_config: list[dict[str, Any]]) -> PolicyEngine:
        """Build a PolicyEngine from a list of rule dicts (e.g. from secrets.toml).

        Each dict must have at minimum: name, decision.
        All other fields are optional and default to empty/False.
        """
        rules: list[PolicyRule] = []
        for cfg in rules_config:
            try:
                rules.append(PolicyRule(**{
                    k: v for k, v in cfg.items()
                    if k in PolicyRule.__dataclass_fields__
                }))
            except TypeError as exc:
                logger.warning("Skipping invalid policy rule %r: %s", cfg.get("name"), exc)
        return cls(rules=rules)

    def evaluate(self, ctx: ActionContext) -> PolicyDecision:
        """Evaluate the ActionContext and return a PolicyDecision.

        Evaluation order: deny → approve → allow → default deny.
        """
        deny_rules = [r for r in self._rules if r.decision == "deny"]
        approve_rules = [r for r in self._rules if r.decision == "approve"]
        allow_rules = [r for r in self._rules if r.decision == "allow"]

        # 1. Deny pass
        for rule in deny_rules:
            if _matches(rule, ctx):
                logger.info(
                    "policy:deny tenant=%s user=%s action=%s rule=%s",
                    ctx.tenant_id, ctx.user_email, ctx.action, rule.name,
                )
                return PolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=rule.reason or f"Denied by policy: {rule.name}",
                    matched_policy=rule.name,
                )

        # 2. Approval pass
        for rule in approve_rules:
            if _matches(rule, ctx):
                logger.info(
                    "policy:approve tenant=%s user=%s action=%s rule=%s",
                    ctx.tenant_id, ctx.user_email, ctx.action, rule.name,
                )
                return PolicyDecision(
                    allowed=True,
                    requires_approval=True,
                    reason=rule.reason or f"Approval required by policy: {rule.name}",
                    matched_policy=rule.name,
                    selected_vendor=rule.vendor_override,
                    selected_playbook=rule.playbook_override,
                )

        # 3. Allow pass
        for rule in allow_rules:
            if _matches(rule, ctx):
                logger.info(
                    "policy:allow tenant=%s user=%s action=%s rule=%s",
                    ctx.tenant_id, ctx.user_email, ctx.action, rule.name,
                )
                return PolicyDecision(
                    allowed=True,
                    requires_approval=False,
                    reason=rule.reason or f"Allowed by policy: {rule.name}",
                    matched_policy=rule.name,
                    selected_vendor=rule.vendor_override,
                    selected_playbook=rule.playbook_override,
                )

        # 4. Default: deny (fail-closed)
        logger.warning(
            "policy:default_deny tenant=%s user=%s action=%s — no rule matched",
            ctx.tenant_id, ctx.user_email, ctx.action,
        )
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason="No policy rule matched this action. Default: deny.",
            matched_policy="default_deny",
        )
