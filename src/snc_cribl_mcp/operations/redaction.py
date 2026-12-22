"""Shared recursive secret-redaction helpers for MCP responses."""

from collections.abc import Mapping
from typing import Any, cast, overload

REDACTED_VALUE = "[REDACTED]"

_SENSITIVE_FIELD_SUFFIXES = (
    "accesskey",
    "apikey",
    "authkey",
    "authrequestheader",
    "authrequestparam",
    "authtokensext",
    "bearer",
    "clientsecretparamvalue",
    "connectionstring",
    "cookie",
    "credential",
    "keytab",
    "oauthheader",
    "oauthparam",
    "passphrase",
    "passwd",
    "password",
    "passwordhash",
    "pem",
    "privatekey",
    "privkey",
    "secret",
    "secretkey",
    "sessionid",
    "token",
    "workspacekey",
)
_SENSITIVE_FIELD_NAMES = {"auth", "authentication", "authorization", "key"}


def _normalize_field_name(name: str) -> str:
    """Normalize config field names for secret-key matching."""
    return "".join(char for char in name.casefold() if char.isalnum())


def is_sensitive_field_name(name: str) -> bool:
    """Return true for common Cribl config or user secret fields, not generic PII."""
    normalized = _normalize_field_name(name)
    singular = normalized.removesuffix("s")
    return (
        normalized in _SENSITIVE_FIELD_NAMES
        or singular in _SENSITIVE_FIELD_NAMES
        or any(normalized.endswith(suffix) or singular.endswith(suffix) for suffix in _SENSITIVE_FIELD_SUFFIXES)
    )


@overload
def redact_sensitive_values(value: Mapping[str, object]) -> dict[str, Any]: ...


@overload
def redact_sensitive_values(value: list[object]) -> list[object]: ...


@overload
def redact_sensitive_values(value: object) -> object: ...


def redact_sensitive_values(value: object) -> object:
    """Recursively return a redacted copy of nested dicts and lists without mutating inputs."""
    if isinstance(value, dict):
        return {
            key: REDACTED_VALUE if is_sensitive_field_name(str(key)) else redact_sensitive_values(child)
            for key, child in cast("dict[object, object]", value).items()
        }
    if isinstance(value, list):
        return [redact_sensitive_values(item) for item in cast("list[object]", value)]
    return value


def redact_all_values(value: object) -> object:
    """Recursively replace every leaf value with ``REDACTED_VALUE`` while preserving container shape."""
    if isinstance(value, dict):
        return {key: redact_all_values(child) for key, child in cast("dict[object, object]", value).items()}
    if isinstance(value, list):
        return [redact_all_values(item) for item in cast("list[object]", value)]
    return REDACTED_VALUE


__all__ = [
    "REDACTED_VALUE",
    "is_sensitive_field_name",
    "redact_all_values",
    "redact_sensitive_values",
]
