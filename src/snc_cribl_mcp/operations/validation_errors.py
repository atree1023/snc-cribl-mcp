"""Utilities for handling SDK validation errors gracefully.

The cribl-control-plane SDK uses Pydantic for response validation. When the
API returns data that doesn't match the SDK's expected schema (due to schema
drift or incomplete type definitions), a ResponseValidationError is raised.

This module provides utilities to extract meaningful error details from these
validation errors and present them to users in a clear, actionable format.
"""

import json
from dataclasses import dataclass
from typing import Any, cast

import httpx
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from fastmcp import Context
from pydantic import ValidationError

from ..models.json_types import JsonValue
from .redaction import is_sensitive_field_name as _is_sensitive_field_name
from .redaction import redact_all_values as _redact_all_values
from .redaction import redact_sensitive_values as _redact_sensitive_values

MAX_JSON_VALUE_LENGTH = 500


class SDKValidationError(Exception):
    """Exception raised when SDK response validation fails.

    This exception wraps the formatted error response that should be returned
    to the user instead of partial results.

    Attributes:
        error_response: The formatted error response dictionary.

    """

    def __init__(self, error_response: dict[str, Any]) -> None:
        """Initialize with the formatted error response.

        Args:
            error_response: The formatted error response dictionary to return to user.

        """
        self.error_response = error_response
        super().__init__(error_response.get("message", "SDK validation failed"))


@dataclass(frozen=True, slots=True)
class ParsedErrorLocation:
    """Parsed location information from a Pydantic validation error.

    Attributes:
        object_index: The index of the object in the items list (0-based).
        object_type_field: The type-specific field name (e.g., "tcpjson", "syslog").
        field_path: List of field names forming the path to the error.
        raw_location: The original location tuple from Pydantic.

    """

    object_index: int | None
    object_type_field: str | None
    field_path: list[str]
    raw_location: tuple[str | int, ...]


@dataclass(frozen=True, slots=True)
class ValidationErrorDetails:
    """Parsed details from a Pydantic validation error.

    Attributes:
        object_index: The index of the object in the items list that failed validation.
        object_type: The inferred type of the object (e.g., "tcpjson", "syslog").
        field_path: The path to the field that caused the error.
        error_type: The Pydantic error type (e.g., "missing", "string_type").
        error_message: The human-readable error message.
        raw_location: The original location tuple from Pydantic.

    """

    object_index: int | None
    object_type: str | None
    field_path: str
    error_type: str
    error_message: str
    raw_location: tuple[str | int, ...]


def _parse_error_location(loc: tuple[str | int, ...]) -> ParsedErrorLocation:
    """Parse a Pydantic error location into structured components.

    The SDK generates locations like: ("body", "items", 6, "tcpjson", "connections", 0, "output")

    Args:
        loc: The location tuple from a Pydantic validation error.

    Returns:
        Parsed location with object index, type field, and remaining path.

    """
    loc_list = list(loc)
    object_index: int | None = None
    object_type_field: str | None = None
    field_path: list[str] = []

    i = 0
    if i < len(loc_list) and loc_list[i] == "body":
        i += 1

    if i < len(loc_list) and loc_list[i] == "items":
        i += 1
        if i < len(loc_list):
            next_val = loc_list[i]
            if isinstance(next_val, int):
                object_index = next_val
                i += 1

    # Next string is typically the type-specific field (e.g., "tcpjson")
    if i < len(loc_list) and isinstance(loc_list[i], str):
        object_type_field = str(loc_list[i])
        i += 1

    while i < len(loc_list):
        field_path.append(str(loc_list[i]))
        i += 1

    return ParsedErrorLocation(
        object_index=object_index,
        object_type_field=object_type_field,
        field_path=field_path,
        raw_location=loc,
    )


class _Unset:
    """Sentinel type for omitted pre-parsed item arguments."""


_UNSET = _Unset()


def _parse_response_items(body: str | None) -> list[object] | None:
    """Parse a counted response body once and return its items list."""
    if not body:
        return None

    try:
        data = cast("object", json.loads(body))
    except json.JSONDecodeError:
        return None

    if not isinstance(data, dict):
        return None

    payload = cast("dict[str, Any]", data)
    items = cast("object", payload.get("items"))
    if not isinstance(items, list):
        return None

    return cast("list[object]", items)


def _get_item_at_index(items: list[object] | None, index: int) -> dict[str, Any] | None:
    """Return the dictionary item at ``index`` if present and valid."""
    if items is None or not 0 <= index < len(items):
        return None

    item = items[index]
    return cast("dict[str, Any]", item) if isinstance(item, dict) else None


def _extract_object_info(
    body: str | None,
    index: int,
    *,
    item: dict[str, Any] | _Unset | None = _UNSET,
) -> tuple[str | None, str | None]:
    """Extract object ID and type from the response body or a pre-parsed item.

    Args:
        body: The raw JSON response body.
        index: The index of the object in the items array.
        item: Optional pre-parsed item dictionary to avoid re-parsing ``body``.

    Returns:
        Tuple of (object_id, object_type) or (None, None) if not found.

    """
    resolved_item = _extract_item(body, index) if isinstance(item, _Unset) else item
    if resolved_item is not None:
        obj_id = resolved_item.get("id") or resolved_item.get("name") or resolved_item.get("_id")
        obj_type = resolved_item.get("type")
        return str(obj_id) if obj_id else None, str(obj_type) if obj_type else None

    return None, None


def _extract_item(body: str | None, index: int) -> dict[str, Any] | None:
    """Extract an object entry from a counted response body."""
    return _get_item_at_index(_parse_response_items(body), index)


def _extract_field_value(
    body: str | None,
    index: int,
    type_field: str | None,
    field_path: list[str],
    *,
    item: dict[str, Any] | _Unset | None = _UNSET,
) -> JsonValue:
    """Extract the parent container for a field from the response body or a pre-parsed item.

    Navigates ``field_path[:-1]`` to return the container holding the failing field.
    If traversal crosses a sensitive key, all values in the returned container are
    redacted via ``_redact_all_values``.

    Args:
        body: The raw JSON response body.
        index: The index of the object in the items array.
        type_field: The type-specific field name (e.g., "tcpjson").
        field_path: The path to the field within the type-specific object.
        item: Optional pre-parsed item dictionary to avoid re-parsing ``body``.

    Returns:
        The parent container (with all values redacted via ``_redact_all_values``
        if traversal crossed a sensitive key), or None if not found.

    """
    resolved_item = _extract_item(body, index) if isinstance(item, _Unset) else item
    if resolved_item is None:
        return None
    try:
        current: JsonValue
        if type_field and type_field in resolved_item:
            current = resolved_item[type_field]
            has_sensitive_key = _is_sensitive_field_name(type_field)
        else:
            current = resolved_item
            has_sensitive_key = False

        # Navigate the field path, stopping one level before the error field
        path_to_navigate = field_path[:-1] if field_path else []
        for part in path_to_navigate:
            if isinstance(current, dict) and part in current:
                has_sensitive_key = has_sensitive_key or _is_sensitive_field_name(part)
                current = current[part]
            elif isinstance(current, list):
                idx = int(part)
                current = current[idx] if 0 <= idx < len(current) else None
            else:
                current = None
            if current is None:
                break
    except KeyError, TypeError, IndexError, ValueError:
        return None
    else:
        if current is not None and has_sensitive_key:
            return cast("JsonValue", _redact_all_values(current))
        return cast("JsonValue", current)


def _format_json_value(value: object, max_length: int = MAX_JSON_VALUE_LENGTH) -> str:
    """Format a value as JSON with truncation for large values.

    Args:
        value: The value to format.
        max_length: Maximum length for the formatted string.

    Returns:
        JSON-formatted string, truncated if necessary.

    """
    try:
        formatted = json.dumps(value, indent=2)
    except TypeError, ValueError:
        return str(value)[:max_length]
    else:
        if len(formatted) > max_length:
            return formatted[: max_length - 3] + "..."
        return formatted


@dataclass(frozen=True, slots=True)
class ErrorMessageContext:
    """Context for building a user-friendly error message.

    Attributes:
        resource_type: The type of resource (e.g., "sources").
        group_id: The group ID.
        object_id: The ID of the object with the error.
        object_type: The type of the object (e.g., "tcpjson").
        type_field: The type-specific field name from the error path.
        field_path: The remaining field path after the type field.
        error_msg: The Pydantic error message.
        error_type: The Pydantic error type.

    """

    resource_type: str
    group_id: str
    object_id: str | None
    object_type: str | None
    type_field: str | None
    field_path: list[str]
    error_msg: str
    error_type: str


def _build_user_friendly_message(ctx: ErrorMessageContext) -> str:
    """Build a user-friendly error message.

    Args:
        ctx: Context containing all parameters for building the message.

    Returns:
        A user-friendly error message string.

    """
    singular_resource = ctx.resource_type.rstrip("s")
    obj_desc = f'"{ctx.object_id}"' if ctx.object_id else f"a {singular_resource}"
    if ctx.object_type:
        obj_desc = (
            f'{ctx.object_type} {singular_resource} "{ctx.object_id}"'
            if ctx.object_id
            else f"a {ctx.object_type} {singular_resource}"
        )

    # Build field description - focus on the parent containing the error
    if ctx.field_path:
        # The last element is the missing field, we want to describe the parent
        parent_path = ctx.field_path[:-1] if len(ctx.field_path) > 1 else ctx.field_path
        missing_field = ctx.field_path[-1] if ctx.field_path else "unknown"
        field_desc = ".".join(parent_path) if parent_path else ctx.type_field or "configuration"
    else:
        field_desc = ctx.type_field or "configuration"
        missing_field = "unknown"

    if ctx.error_type == "missing":
        error_desc = f'the "{field_desc}" field is missing the required "{missing_field}" property'
    elif "type" in ctx.error_type:
        error_desc = f'the "{field_desc}" field has an invalid type'
    else:
        error_desc = f'the "{field_desc}" field is inconsistent with the SDK specification'

    return f'Validation error in {ctx.group_id} group {obj_desc}: {error_desc}. SDK error: "{ctx.error_msg}"'


def parse_validation_error(validation_error: ValidationError) -> list[ValidationErrorDetails]:
    """Parse a Pydantic ValidationError into structured details.

    Args:
        validation_error: The Pydantic ValidationError to parse.

    Returns:
        List of ValidationErrorDetails for each error in the validation failure.

    """
    details: list[ValidationErrorDetails] = []

    for error in validation_error.errors():
        loc = tuple(error.get("loc", ()))
        msg = error.get("msg", "Unknown error")
        error_type = error.get("type", "unknown")

        parsed = _parse_error_location(loc)

        field_path_str = ".".join(parsed.field_path) if parsed.field_path else ""
        if parsed.object_type_field and field_path_str:
            field_path_str = f"{parsed.object_type_field}.{field_path_str}"
        elif parsed.object_type_field:
            field_path_str = parsed.object_type_field

        details.append(
            ValidationErrorDetails(
                object_index=parsed.object_index,
                object_type=parsed.object_type_field,
                field_path=field_path_str,
                error_type=error_type,
                error_message=msg,
                raw_location=loc,
            )
        )

    return details


def format_validation_error_response(
    *,
    resource_type: str,
    product: str,
    group_id: str,
    body: str | None,
    validation_errors: list[ValidationErrorDetails],
) -> dict[str, Any]:
    """Format validation errors into a user-friendly response.

    Args:
        resource_type: The type of resource being fetched (e.g., "sources").
        product: The product name (e.g., "stream", "edge").
        group_id: The group ID where the error occurred.
        body: The raw response body for extracting object details.
        validation_errors: List of parsed validation error details.

    Returns:
        A dictionary with the error response.

    """
    parsed_items = _parse_response_items(body) if body and validation_errors else None
    occurrences: list[
        tuple[
            ValidationErrorDetails,
            ParsedErrorLocation,
            str | None,
            str | None,
            JsonValue,
            str,
        ]
    ] = []
    for error in validation_errors:
        loc = _parse_error_location(error.raw_location)

        object_id: str | None = None
        object_type: str | None = None
        field_value: JsonValue = None
        if loc.object_index is not None:
            item = _get_item_at_index(parsed_items, loc.object_index)
            object_id, object_type = _extract_object_info(body, loc.object_index, item=item)
            field_value = _extract_field_value(
                body,
                loc.object_index,
                loc.object_type_field,
                loc.field_path,
                item=item,
            )

        msg_ctx = ErrorMessageContext(
            resource_type=resource_type,
            group_id=group_id,
            object_id=object_id,
            object_type=object_type,
            type_field=loc.object_type_field,
            field_path=loc.field_path,
            error_msg=error.error_message,
            error_type=error.error_type,
        )
        user_message = _build_user_friendly_message(msg_ctx)
        occurrences.append((error, loc, object_id, object_type, field_value, user_message))

    grouped: dict[
        tuple[str, str, str, str | None],
        list[
            tuple[
                ValidationErrorDetails,
                ParsedErrorLocation,
                str | None,
                str | None,
                JsonValue,
                str,
            ]
        ],
    ] = {}
    for occurrence in occurrences:
        error, loc, _object_id, _object_type, _field_value, _user_message = occurrence
        signature = (
            error.field_path,
            error.error_type,
            error.error_message,
            loc.object_type_field,
        )
        grouped.setdefault(signature, []).append(occurrence)

    error_details: list[dict[str, Any]] = []
    primary_message: str | None = None
    for matching_occurrences in grouped.values():
        error, loc, object_id, object_type, field_value, user_message = matching_occurrences[0]
        occurrence_count = len(matching_occurrences)

        if occurrence_count > 1:
            field_name = error.field_path or "$"
            resource_label = resource_type.removesuffix("s")
            user_message = (
                f"{occurrence_count} {resource_label} records failed SDK validation for '{field_name}': {error.error_message}"
            )

        if primary_message is None:
            primary_message = user_message

        error_entry: dict[str, Any] = {
            "message": user_message,
            "object_id": object_id,
            "object_type": object_type,
            "field": error.field_path,
            "error_type": error.error_type,
        }

        if occurrence_count > 1:
            error_entry["object_id"] = None
            error_entry["occurrence_count"] = occurrence_count
        elif field_value is not None:
            error_entry["actual_value"] = _format_json_value(_redact_sensitive_values(field_value))
            error_entry["help"] = (
                "The value shown above was returned by the Cribl API but does not match "
                "the SDK's expected schema. Check the Cribl UI to ensure this configuration "
                "is complete and valid."
            )

        error_details.append(error_entry)

    return {
        "status": "validation_error",
        "message": primary_message or (f"The Cribl API returned {resource_type} data that the SDK could not validate."),
        "product": product,
        "group_id": group_id,
        "resource_type": resource_type,
        "error_count": len(validation_errors),
        "unique_error_count": len(error_details),
        "errors": error_details,
        "resolution": (
            "This error occurs when the Cribl API returns data that doesn't match the SDK's "
            "expected format. Common causes include: incomplete configuration (missing required "
            "fields), SDK version mismatch, or Cribl features not yet supported by the SDK. "
            "Review the affected object in the Cribl UI and ensure all required fields are populated."
        ),
    }


def format_response_validation_error(
    *,
    exc: ResponseValidationError,
    resource_type: str,
    product: str,
    group_id: str,
) -> dict[str, Any]:
    """Convert an SDK ``ResponseValidationError`` into a redacted response dictionary.

    Args:
        exc: The ``ResponseValidationError`` raised by the SDK.
        resource_type: The type of resource being fetched (e.g., "sources").
        product: The product name (e.g., "stream", "edge", "packs").
        group_id: The group ID or scope label where the error occurred.

    Returns:
        A structured ``validation_error`` dictionary with sensitive values redacted.

    """
    cause = exc.cause
    body = exc.body if hasattr(exc, "body") else None
    validation_errors = parse_validation_error(cause) if isinstance(cause, ValidationError) else []
    return format_validation_error_response(
        resource_type=resource_type,
        product=product,
        group_id=group_id,
        body=body,
        validation_errors=validation_errors,
    )


def format_validation_error_log_message(error_response: dict[str, Any]) -> str:
    """Format a concise, redacted summary message for MCP error notifications.

    Args:
        error_response: A formatted error response returned by ``format_validation_error_response``.

    Returns:
        A notification string naming the resource, product, group, and redacted validation summary.

    """
    product = error_response.get("product", "unknown")
    group_id = error_response.get("group_id", "unknown")
    resource_type = error_response.get("resource_type", "resources")
    summary = error_response.get(
        "message",
        f"The Cribl API returned {resource_type} data that the SDK could not validate.",
    )
    return f"SDK validation error for {resource_type} in {product} ({group_id}): {summary}"


async def report_response_validation_error(
    ctx: Context,
    *,
    exc: ResponseValidationError,
    resource_type: str,
    product: str,
    group_id: str,
) -> dict[str, Any]:
    """Format a redacted validation error response and emit a redacted MCP error notification.

    Args:
        ctx: FastMCP context used to emit the error notification.
        exc: The ``ResponseValidationError`` raised by the SDK.
        resource_type: The type of resource being fetched (e.g., "sources").
        product: The product name (e.g., "stream", "edge").
        group_id: The group ID or scope label where the error occurred.

    Returns:
        The structured ``validation_error`` dictionary with sensitive values redacted.

    """
    error_response = format_response_validation_error(
        exc=exc,
        resource_type=resource_type,
        product=product,
        group_id=group_id,
    )
    await ctx.error(format_validation_error_log_message(error_response))
    return error_response


_MIN_ELLIPSIS_LENGTH = 3


def _bound_error_text(text: str, max_length: int) -> str:
    """Bound an error message to ``max_length`` characters."""
    if max_length <= 0:
        return ""
    if len(text) <= max_length:
        return text
    if max_length <= _MIN_ELLIPSIS_LENGTH:
        return text[:max_length]
    return f"{text[: max_length - _MIN_ELLIPSIS_LENGTH]}..."


def _extract_redacted_json_body(raw_body: str | None) -> str | None:
    """Parse a JSON object or array body and return a compact redacted string."""
    if not raw_body:
        return None
    stripped = raw_body.strip()
    if not stripped:
        return None
    try:
        parsed = cast("object", json.loads(stripped))
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict | list):
        return None
    redacted = _redact_sensitive_values(parsed)
    try:
        return json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
    except TypeError, ValueError:
        return None


def _response_body_text(response: object) -> str | None:
    """Safely extract text from an HTTP response without raising on unread streams."""
    if response is None:
        return None
    try:
        text = getattr(response, "text", None)
    except httpx.ResponseNotRead, AttributeError, RuntimeError:
        return None
    return text if isinstance(text, str) else None


def _format_http_status_summary(
    prefix: str,
    *,
    status_code: int | None,
    reason_phrase: object,
    raw_body: str | None,
) -> str:
    """Build a safe HTTP status summary with optional compact redacted JSON body."""
    reason = reason_phrase.strip() if isinstance(reason_phrase, str) and reason_phrase.strip() else None
    if isinstance(status_code, int) and not isinstance(status_code, bool):
        status_part = f"HTTP {status_code} {reason}" if reason else f"HTTP {status_code}"
        header = f"{prefix} ({status_part})" if prefix else status_part
    else:
        header = prefix or "HTTP error"

    redacted_body = _extract_redacted_json_body(raw_body)
    if redacted_body:
        return f"{header}: {redacted_body}"
    return header


def sanitize_exception_message(exc: BaseException, *, max_length: int = 2000) -> str:
    """Return a bounded, secret-redacted diagnostic message for an exception.

    Formats ``ResponseValidationError`` and Pydantic ``ValidationError`` via the
    redacted validation formatter so raw ``input_value`` dumps are never exposed.
    For ``CriblControlPlaneError`` (including ``APIError``) and
    ``httpx.HTTPStatusError``, returns the HTTP status summary plus a compact
    redacted JSON body when the response body is JSON, omitting non-JSON bodies.
    """
    if isinstance(exc, ResponseValidationError):
        formatted = format_response_validation_error(
            exc=exc,
            resource_type="response",
            product="cribl",
            group_id="api",
        )
        summary = str(formatted.get("message") or "SDK response validation failed.")
    elif isinstance(exc, ValidationError):
        formatted = format_validation_error_response(
            resource_type="response",
            product="cribl",
            group_id="api",
            body=None,
            validation_errors=parse_validation_error(exc),
        )
        summary = str(formatted.get("message") or "Validation failed.")
    elif isinstance(exc, CriblControlPlaneError):
        raw_response = getattr(exc, "raw_response", None)
        body_attr = getattr(exc, "body", None)
        raw_body = body_attr if isinstance(body_attr, str) and body_attr.strip() else _response_body_text(raw_response)
        status_code = getattr(exc, "status_code", None)
        reason_phrase = getattr(raw_response, "reason_phrase", None) if raw_response is not None else None
        summary = _format_http_status_summary(
            "Cribl API error",
            status_code=status_code if isinstance(status_code, int) else None,
            reason_phrase=reason_phrase,
            raw_body=raw_body,
        )
    elif isinstance(exc, httpx.HTTPStatusError):
        response = exc.response
        summary = _format_http_status_summary(
            "",
            status_code=response.status_code if isinstance(response.status_code, int) else None,
            reason_phrase=getattr(response, "reason_phrase", None),
            raw_body=_response_body_text(response),
        )
    else:
        message = str(exc).strip()
        if not message:
            summary = type(exc).__name__
        else:
            redacted_json = _extract_redacted_json_body(message)
            summary = redacted_json if redacted_json is not None else message

    return _bound_error_text(summary, max_length)


__all__ = [
    "SDKValidationError",
    "ValidationErrorDetails",
    "format_response_validation_error",
    "format_validation_error_log_message",
    "format_validation_error_response",
    "parse_validation_error",
    "report_response_validation_error",
    "sanitize_exception_message",
]
