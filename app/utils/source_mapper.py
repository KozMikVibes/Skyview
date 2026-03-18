from __future__ import annotations

# ---------------------------------------------------------------------------
# Canonical source name registry
# ---------------------------------------------------------------------------

# Maps lowercase raw source strings → canonical display names.
# Add new entries here as integrations are added.
CANONICAL_SOURCES: dict[str, str] = {
    "opencti": "OpenCTI",
    "open cti": "OpenCTI",
    "xsoar": "XSOAR",
    "cortex xsoar": "XSOAR",
    "edr": "EDR",
    "threat feed": "Threat Feed",
    "threatfeed": "Threat Feed",
    "cache": "Dashboard Cache",
    "dashboard cache": "Dashboard Cache",
    "siem": "SIEM",
    "derived": "Derived Analytics",
    "derived analytics": "Derived Analytics",
}


def normalize_source(raw: str) -> str:
    """Return the canonical display name for a raw source string.

    Case-insensitive. Returns the original value (stripped) if not found.
    """
    key = str(raw).strip().lower()
    return CANONICAL_SOURCES.get(key, str(raw).strip())


def all_known_sources() -> list[str]:
    """Return a sorted list of all canonical source display names."""
    return sorted(set(CANONICAL_SOURCES.values()))
