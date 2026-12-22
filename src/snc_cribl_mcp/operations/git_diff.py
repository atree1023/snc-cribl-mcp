"""Bound public Git diffs independently of upstream line-limit behavior."""

import json
import re
from typing import Any

from .redaction import REDACTED_VALUE, is_sensitive_field_name

MAX_DIFF_BYTES = 256_000
_MAX_FILES = 100
_MAX_TEXT_CHARS = 8192

_DIFF_PREFIX_RE = re.compile(r"^[+\- ]?\s*")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_INLINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_CREDENTIALED_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@\"'`,;]+:[^/\s@\"'`,;]+)(@)")
_BEARER_TOKEN_RE = re.compile(r"\b(Bearer)\s+([^\s\"'`,;\\]+)", re.IGNORECASE)
_JSON_QUOTED_KV_RE = re.compile(r"""(["'])([A-Za-z0-9_.-]+)\1(\s*:\s*)(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')""")
_JSON_SCALAR_KV_RE = re.compile(r"""(["'])([A-Za-z0-9_.-]+)\1(\s*:\s*)([^\s,}\]"']+)""")
_YAML_KV_RE = re.compile(r"""^([+\- ]?\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(\s*:\s*)(.+?)\s*$""")
_INLINE_ASSIGN_RE = re.compile(r"""(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]+)(=)(?:"([^"]*)"|'([^']*)'|([^\s&;,"'`]+))""")
_STRUCTURAL_VALUES = frozenset({"", "null", "~", "true", "false", "{}", "[]", "{", "[", "|", "|-", "|+", ">", ">-", ">+"})


def _redact_json_quoted_kv(match: re.Match[str]) -> str:
    """Redact quoted JSON key-value pairs whose key is sensitive."""
    key_quote, key, sep, double_quoted, single_quoted = match.groups()
    if not is_sensitive_field_name(key):
        return match.group(0)
    if double_quoted is not None:
        return f'{key_quote}{key}{key_quote}{sep}"{REDACTED_VALUE}"' if double_quoted else match.group(0)
    if single_quoted:
        return f"{key_quote}{key}{key_quote}{sep}'{REDACTED_VALUE}'"
    return match.group(0)


def _redact_json_scalar_kv(match: re.Match[str]) -> str:
    """Redact unquoted scalar JSON key-value pairs whose key is sensitive."""
    key_quote, key, sep, raw_value = match.groups()
    if raw_value.casefold() in _STRUCTURAL_VALUES or not is_sensitive_field_name(key):
        return match.group(0)
    return f"{key_quote}{key}{key_quote}{sep}{REDACTED_VALUE}"


def _redact_yaml_kv(line: str) -> str:
    """Redact unquoted YAML key-value lines whose key is sensitive."""
    match = _YAML_KV_RE.match(line)
    if match is None:
        return line
    prefix, key, sep, raw_value = match.groups()
    if not is_sensitive_field_name(key):
        return line
    if raw_value.casefold() in _STRUCTURAL_VALUES:
        return line
    if raw_value[0] in {'"', "'"} and raw_value.endswith(raw_value[0]):
        inner = raw_value[1:-1]
        if not inner:
            return line
        quote = raw_value[0]
        return f"{prefix}{key}{sep}{quote}{REDACTED_VALUE}{quote}"
    return f"{prefix}{key}{sep}{REDACTED_VALUE}"


def _redact_inline_assign(match: re.Match[str]) -> str:
    """Redact key=value assignments (env files, query strings, connection strings) for sensitive keys."""
    key, eq, double_quoted, single_quoted, bare = match.groups()
    if not is_sensitive_field_name(key):
        return match.group(0)
    if double_quoted is not None:
        return f'{key}{eq}"{REDACTED_VALUE}"' if double_quoted else match.group(0)
    if single_quoted is not None:
        return f"{key}{eq}'{REDACTED_VALUE}'" if single_quoted else match.group(0)
    if bare is None or bare.casefold() in _STRUCTURAL_VALUES:
        return match.group(0)
    return f"{key}{eq}{REDACTED_VALUE}"


def _redact_diff_line(content: str, *, in_pem_block: bool) -> tuple[str, bool]:
    """Redact secrets from one diff line while tracking multi-line PEM private key blocks."""
    if in_pem_block:
        prefix_match = _DIFF_PREFIX_RE.match(content)
        prefix = prefix_match.group(0) if prefix_match else ""
        next_in_pem = _PEM_END_RE.search(content) is None
        return f"{prefix}{REDACTED_VALUE}", next_in_pem

    redacted = _PEM_INLINE_RE.sub(REDACTED_VALUE, content)
    pem_begin = _PEM_BEGIN_RE.search(redacted)
    if pem_begin is not None:
        return f"{redacted[: pem_begin.start()]}{REDACTED_VALUE}", True

    redacted = _CREDENTIALED_URL_RE.sub(rf"\1{REDACTED_VALUE}\3", redacted)
    redacted = _JSON_QUOTED_KV_RE.sub(_redact_json_quoted_kv, redacted)
    redacted = _JSON_SCALAR_KV_RE.sub(_redact_json_scalar_kv, redacted)
    redacted = _redact_yaml_kv(redacted)
    redacted = _INLINE_ASSIGN_RE.sub(_redact_inline_assign, redacted)
    redacted = _BEARER_TOKEN_RE.sub(rf"\1 {REDACTED_VALUE}", redacted)
    return redacted, False


def _bounded_fields(value: dict[str, Any], *, content_override: str | None = None) -> dict[str, Any]:
    """Copy scalar diff metadata, clipping unusually large strings."""
    result: dict[str, Any] = {}
    for key, raw_item in value.items():
        item = content_override if key == "content" and content_override is not None else raw_item
        if isinstance(item, str):
            result[key] = item[:_MAX_TEXT_CHARS]
            if len(item) > _MAX_TEXT_CHARS:
                result["content_truncated"] = True
        elif item is None or isinstance(item, bool | int | float):
            result[key] = item
    return result


def _json_size(value: object) -> int:
    """Count conservatively, including JSON escaping and whitespace."""
    return len(json.dumps(value).encode())


def bounded_diff(  # ruff: ignore[complex-structure, too-many-branches, too-many-statements] - one shared budget across nested files, hunks and lines
    files: list[dict[str, Any]], *, line_limit: int, line_offset: int
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a bounded, secret-redacted diff page and explicit continuation metadata.

    Offsets count hunk lines across files. Hashes and summaries must be computed
    from the original files before calling this presentation-only helper.
    A zero line limit removes only the line cap, never the byte/file caps.
    """
    if line_limit < 0 or line_offset < 0:
        msg = "diff_line_limit and line_offset must be zero or greater."
        raise ValueError(msg)
    total_lines = sum(len(block.get("lines", [])) for file in files for block in file.get("blocks", []))
    output: list[dict[str, Any]] = []
    seen = returned = 0
    size = 100
    clipped = False
    stopped = False
    for file in files:
        blocks: list[dict[str, Any]] = []
        file_output = {**_bounded_fields(file), "blocks": blocks}
        file_size = _json_size(file_output)
        if len(output) >= _MAX_FILES or size + file_size > MAX_DIFF_BYTES:
            stopped = True
            break
        added_file = False
        for block in file.get("blocks", []):
            lines: list[dict[str, Any]] = []
            block_output = {**_bounded_fields(block), "lines": lines}
            block_size = _json_size(block_output)
            in_pem_block = False
            for line in block.get("lines", []):
                raw_content = line.get("content")
                redacted_content: str | None = None
                if isinstance(raw_content, str):
                    redacted_content, in_pem_block = _redact_diff_line(raw_content, in_pem_block=in_pem_block)
                if seen < line_offset:
                    seen += 1
                    continue
                if line_limit and returned >= line_limit:
                    stopped = True
                    break
                line_output = _bounded_fields(line, content_override=redacted_content)
                line_size = _json_size(line_output) + 2
                overhead = (file_size if not added_file else 0) + (block_size if not lines else 0)
                if size + overhead + line_size > MAX_DIFF_BYTES:
                    stopped = True
                    break
                if not added_file:
                    output.append(file_output)
                    added_file = True
                    size += file_size
                if not lines:
                    blocks.append(block_output)
                    size += block_size
                lines.append(line_output)
                clipped |= bool(line_output.get("content_truncated"))
                size += line_size
                seen += 1
                returned += 1
            if stopped:
                break
        if not added_file and not file.get("blocks") and line_offset == 0:
            output.append(file_output)
            size += file_size
        clipped |= bool(file_output.get("content_truncated")) or any(b.get("content_truncated") for b in blocks)
        if stopped:
            break
    upstream_truncated = any(file.get("isTooBig") or file.get("is_too_big") for file in files)
    return {"count": 1, "items": [{"diffJson": output}]}, {
        "line_limit": line_limit,
        "line_offset": line_offset,
        "total_lines": total_lines,
        "returned_lines": returned,
        "returned_files": len(output),
        "truncated": stopped or clipped or upstream_truncated or line_offset > 0,
        "content_truncated": clipped,
        "upstream_truncated": upstream_truncated,
        "byte_limit": MAX_DIFF_BYTES,
        "next_line_offset": line_offset + returned if returned and line_offset + returned < total_lines else None,
    }
