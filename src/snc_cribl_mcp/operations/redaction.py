"""Shared recursive secret-redaction and persisted-error sanitization helpers."""

import re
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

_RAW_BODY_PATTERN = re.compile(
    r"(?is)(\.\s*Body:\s*|\b(?:response|raw)\s+body\s*[:=]\s*|\bBody:\s*).*$",
)
_AUTH_SCHEME_PATTERN = re.compile(
    r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+",
)
_URL_CREDENTIALS_PATTERN = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]+:[^\s/@]+)@",
)
_QUOTED_KV_STRING_PATTERN = re.compile(
    r"""(["'])([^"'\r\n]{1,64})\1(\s*:\s*)(?:(")(?:[^"\\\n]|\\.)*"|(')(?:[^'\\\n]|\\.)*')""",
)
_QUOTED_KV_SCALAR_PATTERN = re.compile(
    r"""(["'])([^"'\r\n]{1,64})\1(\s*:\s*)([^\s,}\]"']+)""",
)
_SENSITIVE_HEADER_PATTERN = re.compile(
    r"""(?i)\b(Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token|Cookie|Set-Cookie)(\s*[:=]\s*)([^\r\n,;"'}\]]+)""",
)
_ASSIGNMENT_KV_PATTERN = re.compile(
    r"""(?i)\b([A-Za-z0-9_.-]{1,64})(\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s,&;'"}\]]+))""",
)
_COLON_KV_PATTERN = re.compile(
    r"""(?i)\b([A-Za-z0-9_.-]{1,64})(\s*:\s*(?!//))(?:"([^"]*)"|'([^']*)'|([^\s,&;'"}\]=]+))""",
)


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


def _replace_quoted_kv_string(match: re.Match[str]) -> str:
    """Mask quoted string values whose key is classified as sensitive."""
    key_quote, key, sep, dbl_quote, sgl_quote = match.groups()
    if not is_sensitive_field_name(key):
        return match.group(0)
    val_quote = dbl_quote or sgl_quote
    return f"{key_quote}{key}{key_quote}{sep}{val_quote}{REDACTED_VALUE}{val_quote}"


def _replace_quoted_kv_scalar(match: re.Match[str]) -> str:
    """Mask non-null scalar values whose quoted key is classified as sensitive."""
    key_quote, key, sep, value = match.groups()
    if not is_sensitive_field_name(key) or value.casefold() in {"null", "none", "true", "false"}:
        return match.group(0)
    return f'{key_quote}{key}{key_quote}{sep}"{REDACTED_VALUE}"'


def _replace_unquoted_kv(match: re.Match[str]) -> str:
    """Mask query/form/log key-value assignments whose key is classified as sensitive."""
    key, sep, dbl_val, sgl_val, bare_val = match.groups()
    if not is_sensitive_field_name(key):
        return match.group(0)
    if dbl_val is not None:
        return f'{key}{sep}"{REDACTED_VALUE}"'
    if sgl_val is not None:
        return f"{key}{sep}'{REDACTED_VALUE}'"
    if bare_val is not None and bare_val.casefold() in {"null", "none", "true", "false"}:
        return match.group(0)
    return f"{key}{sep}{REDACTED_VALUE}"


def redact_sensitive_text(text: str) -> str:
    """Strip raw HTTP response bodies, bearer tokens, auth headers, and secret key-value pairs."""
    if not text:
        return text
    sanitized = _RAW_BODY_PATTERN.sub(rf"\1{REDACTED_VALUE}", text)
    sanitized = _URL_CREDENTIALS_PATTERN.sub(rf"\1{REDACTED_VALUE}@", sanitized)
    sanitized = _QUOTED_KV_STRING_PATTERN.sub(_replace_quoted_kv_string, sanitized)
    sanitized = _QUOTED_KV_SCALAR_PATTERN.sub(_replace_quoted_kv_scalar, sanitized)
    sanitized = _SENSITIVE_HEADER_PATTERN.sub(rf"\1\2{REDACTED_VALUE}", sanitized)
    sanitized = _AUTH_SCHEME_PATTERN.sub(rf"\1 {REDACTED_VALUE}", sanitized)
    sanitized = _ASSIGNMENT_KV_PATTERN.sub(_replace_unquoted_kv, sanitized)
    return _COLON_KV_PATTERN.sub(_replace_unquoted_kv, sanitized)


def _extract_exception_status_code(exc: BaseException) -> int | None:
    """Extract an integer HTTP status code from SDK or httpx exceptions when present."""
    for candidate in (
        getattr(exc, "status_code", None),
        getattr(getattr(exc, "raw_response", None), "status_code", None),
        getattr(getattr(exc, "response", None), "status_code", None),
    ):
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            return candidate
    return None


def _extract_raw_response_body(exc: BaseException) -> str | None:
    """Extract raw HTTP response body text carried by an SDK or httpx exception."""
    for candidate in (
        getattr(exc, "body", None),
        getattr(getattr(exc, "raw_response", None), "text", None),
        getattr(getattr(exc, "response", None), "text", None),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate
    return None


def sanitize_exception_message(exc: BaseException) -> str:
    """Return a concise, redacted diagnostic string for an exception."""
    message = str(exc)
    raw_body = _extract_raw_response_body(exc)
    if raw_body is not None:
        stripped_body = raw_body.strip()
        if raw_body in message:
            message = message.replace(raw_body, REDACTED_VALUE)
        elif stripped_body and stripped_body in message:
            message = message.replace(stripped_body, REDACTED_VALUE)
    sanitized = redact_sensitive_text(message).strip()
    if not sanitized or sanitized == REDACTED_VALUE:
        status_code = _extract_exception_status_code(exc)
        if status_code is not None:
            return f"Upstream HTTP {status_code} error ({REDACTED_VALUE})"
        return f"{type(exc).__name__} ({REDACTED_VALUE})" if sanitized == REDACTED_VALUE else ""
    return sanitized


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


@overload
def sanitize_persisted_payload(value: Mapping[str, object]) -> dict[str, Any]: ...


@overload
def sanitize_persisted_payload(value: list[object]) -> list[object]: ...


@overload
def sanitize_persisted_payload(value: str) -> str: ...


@overload
def sanitize_persisted_payload(value: object) -> object: ...


def sanitize_persisted_payload(value: object) -> object:
    """Recursively sanitize dicts, lists, and strings before SQLite persistence or reload."""
    if isinstance(value, dict):
        return {
            key: REDACTED_VALUE if is_sensitive_field_name(str(key)) else sanitize_persisted_payload(child)
            for key, child in cast("dict[object, object]", value).items()
        }
    if isinstance(value, list):
        return [sanitize_persisted_payload(item) for item in cast("list[object]", value)]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


__all__ = [
    "REDACTED_VALUE",
    "is_sensitive_field_name",
    "redact_all_values",
    "redact_sensitive_text",
    "redact_sensitive_values",
    "sanitize_exception_message",
    "sanitize_persisted_payload",
]
