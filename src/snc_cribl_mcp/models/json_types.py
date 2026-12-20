"""Shared JSON value typing and deterministic canonical JSON digest helpers."""

import hashlib
import json

type JsonValue = dict[str, JsonValue] | list[JsonValue] | str | int | float | bool | None


def canonical_json_digest(value: object) -> str:
    """Return a deterministic SHA-256 digest for JSON-compatible data."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(payload).hexdigest()


__all__ = [
    "JsonValue",
    "canonical_json_digest",
]
