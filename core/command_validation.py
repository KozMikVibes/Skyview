from __future__ import annotations

"""Command input validation and normalization.

All user-supplied parameter values MUST pass through this module before
being handed to ActionService.  This is the last line of defense against:
  - malformed IOC values
  - injection via newlines / control characters
  - oversized inputs
  - type mismatches

Security contract:
  - normalize() is always called before validate().
  - validate() raises ValidationError on any failure.
  - No value that fails validation ever reaches ActionService.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from core.command_registry import (
    VALID_ASSET_CLASSES,
    VALID_SEVERITIES,
    VALID_TARGET_TYPES,
    CommandDefinition,
    ParamSchema,
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ValidationError(Exception):
    """Raised when a parameter value fails validation.

    The message is safe to display in the UI.
    """
    def __init__(self, param_name: str, message: str) -> None:
        super().__init__(message)
        self.param_name = param_name
        self.message = message


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOSTNAME_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
)
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+[a-zA-Z]{2,}$"
)
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32,128}$")


def normalize_string(value: str) -> str:
    """Strip control characters, leading/trailing whitespace, and normalize case."""
    value = _CONTROL_CHAR_RE.sub("", value)
    return value.strip()


def normalize_ip(value: str) -> str:
    """Normalize an IP address to its canonical form."""
    return normalize_string(value).lower()


def normalize_domain(value: str) -> str:
    """Normalize a domain to lowercase, strip trailing dot."""
    return normalize_string(value).lower().rstrip(".")


def normalize_hostname(value: str) -> str:
    """Normalize a hostname to uppercase (Windows convention)."""
    return normalize_string(value).upper()


def normalize_hash(value: str) -> str:
    """Normalize a hash to lowercase hex."""
    return normalize_string(value).lower()


def normalize_value(value: str, param_type: str) -> str:
    """Dispatch normalization by param_type."""
    if param_type == "ip":
        return normalize_ip(value)
    if param_type == "domain":
        return normalize_domain(value)
    if param_type == "hostname":
        return normalize_hostname(value)
    if param_type == "hash":
        return normalize_hash(value)
    return normalize_string(value)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _validate_ip(value: str, schema: ParamSchema) -> None:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValidationError(schema.name, f"'{value}' is not a valid IP address.")


def _validate_domain(value: str, schema: ParamSchema) -> None:
    if not _DOMAIN_RE.match(value) or len(value) > schema.max_length:
        raise ValidationError(schema.name, f"'{value}' is not a valid domain name.")


def _validate_hostname(value: str, schema: ParamSchema) -> None:
    if not _HOSTNAME_RE.match(value) or len(value) > schema.max_length:
        raise ValidationError(schema.name, f"'{value}' is not a valid hostname.")


def _validate_hash(value: str, schema: ParamSchema) -> None:
    if not _HASH_RE.match(value):
        raise ValidationError(schema.name, f"'{value}' is not a valid hash (MD5/SHA1/SHA256).")


def _validate_enum(value: str, schema: ParamSchema) -> None:
    if value not in schema.enum_options:
        raise ValidationError(
            schema.name,
            f"'{value}' is not a valid option. Choose from: {', '.join(schema.enum_options)}",
        )


def _validate_string(value: str, schema: ParamSchema) -> None:
    if len(value) > schema.max_length:
        raise ValidationError(
            schema.name,
            f"Value exceeds maximum length of {schema.max_length} characters.",
        )
    if not value and schema.required:
        raise ValidationError(schema.name, f"'{schema.label}' is required.")


def validate_param(raw_value: str, schema: ParamSchema) -> str:
    """Normalize then validate a single parameter value.

    Returns the normalized value on success.
    Raises ValidationError on failure.
    """
    normalized = normalize_value(raw_value, schema.param_type)

    if not normalized:
        if schema.required:
            raise ValidationError(schema.name, f"'{schema.label}' is required.")
        return normalized

    if schema.param_type == "ip":
        _validate_ip(normalized, schema)
    elif schema.param_type == "domain":
        _validate_domain(normalized, schema)
    elif schema.param_type == "hostname":
        _validate_hostname(normalized, schema)
    elif schema.param_type == "hash":
        _validate_hash(normalized, schema)
    elif schema.param_type == "enum":
        _validate_enum(normalized, schema)
    else:
        _validate_string(normalized, schema)

    return normalized


def validate_all_params(
    raw_params: dict[str, str],
    command: CommandDefinition,
) -> dict[str, str]:
    """Validate and normalize all parameters for a command.

    Args:
        raw_params: Dict of param_name → raw string value from the UI.
        command:    The CommandDefinition being executed.

    Returns:
        Dict of param_name → normalized, validated value.

    Raises:
        ValidationError: On the first failing parameter.
    """
    validated: dict[str, str] = {}
    for schema in command.parameters:
        raw = raw_params.get(schema.name, "")
        validated[schema.name] = validate_param(raw, schema)
    return validated


# ---------------------------------------------------------------------------
# IOC type auto-detection (convenience helper for the UI)
# ---------------------------------------------------------------------------

def detect_ioc_type(value: str) -> str | None:
    """Best-effort IOC type detection from a raw value string.

    Returns one of: "ip", "domain", "hash", or None if undetectable.
    """
    v = normalize_string(value)
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _HASH_RE.match(v):
        return "hash"
    if _DOMAIN_RE.match(v):
        return "domain"
    return None
