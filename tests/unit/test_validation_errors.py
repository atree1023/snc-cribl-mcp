"""Unit tests for operations.validation_errors module.

Covers utilities for parsing Pydantic validation errors and formatting
user-friendly error responses.
"""

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cribl_control_plane.errors import ResponseValidationError
from fastmcp import Client, Context
from pydantic import BaseModel, ValidationError

import snc_cribl_mcp.config as config_module
from snc_cribl_mcp.operations.validation_errors import (
    ErrorMessageContext,
    SDKValidationError,
    ValidationErrorDetails,
    _build_user_friendly_message,
    _extract_field_value,
    _extract_object_info,
    _format_json_value,
    _parse_error_location,
    _redact_sensitive_values,
    format_response_validation_error,
    format_validation_error_log_message,
    format_validation_error_response,
    parse_validation_error,
    report_response_validation_error,
)
from snc_cribl_mcp.server import app


class TestSDKValidationError:
    """Tests for SDKValidationError exception class."""

    def test_exception_with_message(self) -> None:
        """Error response message is used as exception message."""
        error_response = {
            "status": "validation_error",
            "message": "Test error message",
        }
        exc = SDKValidationError(error_response)

        assert str(exc) == "Test error message"
        assert exc.error_response == error_response

    def test_exception_without_message(self) -> None:
        """Falls back to default message when message not in response."""
        error_response: dict[str, Any] = {"status": "validation_error"}
        exc = SDKValidationError(error_response)

        assert str(exc) == "SDK validation failed"
        assert exc.error_response == error_response


class TestParseErrorLocation:
    """Tests for _parse_error_location helper."""

    def test_full_location_path(self) -> None:
        """Parses full SDK-style location path."""
        loc = ("body", "items", 6, "tcpjson", "connections", 0, "output")

        result = _parse_error_location(loc)

        assert result.object_index == 6
        assert result.object_type_field == "tcpjson"
        assert result.field_path == ["connections", "0", "output"]
        assert result.raw_location == loc

    def test_location_without_body_prefix(self) -> None:
        """Parses location without body prefix."""
        loc = ("items", 2, "syslog", "host")

        result = _parse_error_location(loc)

        assert result.object_index == 2
        assert result.object_type_field == "syslog"
        assert result.field_path == ["host"]
        assert result.raw_location == loc

    def test_location_without_items(self) -> None:
        """Parses location without items array reference."""
        loc = ("body", "config", "setting")

        result = _parse_error_location(loc)

        assert result.object_index is None
        assert result.object_type_field == "config"
        assert result.field_path == ["setting"]

    def test_empty_location(self) -> None:
        """Handles empty location tuple."""
        loc: tuple[str | int, ...] = ()

        result = _parse_error_location(loc)

        assert result.object_index is None
        assert result.object_type_field is None
        assert result.field_path == []
        assert result.raw_location == ()

    def test_items_without_index(self) -> None:
        """Handles items followed by non-integer."""
        loc = ("body", "items", "type", "field")

        result = _parse_error_location(loc)

        # "items" is processed, next is "type" (string, not int), so no index
        assert result.object_index is None
        assert result.object_type_field == "type"
        assert result.field_path == ["field"]

    def test_only_body_items_index(self) -> None:
        """Handles location with only body, items, and index."""
        loc = ("body", "items", 3)

        result = _parse_error_location(loc)

        assert result.object_index == 3
        assert result.object_type_field is None
        assert result.field_path == []


class TestExtractObjectInfo:
    """Tests for _extract_object_info helper."""

    def test_extracts_id_and_type(self) -> None:
        """Extracts id and type from body at given index."""
        body = '{"items": [{"id": "src1", "type": "http"}, {"id": "src2", "type": "syslog"}]}'

        obj_id, obj_type = _extract_object_info(body, 1)

        assert obj_id == "src2"
        assert obj_type == "syslog"

    def test_extracts_name_when_no_id(self) -> None:
        """Falls back to name when id not present."""
        body = '{"items": [{"name": "my-source", "type": "http"}]}'

        obj_id, obj_type = _extract_object_info(body, 0)

        assert obj_id == "my-source"
        assert obj_type == "http"

    def test_extracts_underscore_id(self) -> None:
        """Falls back to _id when id and name not present."""
        body = '{"items": [{"_id": "internal-id", "type": "kafka"}]}'

        obj_id, obj_type = _extract_object_info(body, 0)

        assert obj_id == "internal-id"
        assert obj_type == "kafka"

    def test_returns_none_for_none_body(self) -> None:
        """Returns (None, None) when body is None."""
        obj_id, obj_type = _extract_object_info(None, 0)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_for_invalid_json(self) -> None:
        """Returns (None, None) for invalid JSON."""
        body = "not valid json"

        obj_id, obj_type = _extract_object_info(body, 0)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_for_out_of_range_index(self) -> None:
        """Returns (None, None) when index is out of range."""
        body = '{"items": [{"id": "src1"}]}'

        obj_id, obj_type = _extract_object_info(body, 10)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_for_negative_index(self) -> None:
        """Returns (None, None) when index is negative."""
        body = '{"items": [{"id": "src1"}]}'

        obj_id, obj_type = _extract_object_info(body, -1)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_when_no_items_key(self) -> None:
        """Returns (None, None) when items key missing."""
        body = '{"data": [{"id": "src1"}]}'

        obj_id, obj_type = _extract_object_info(body, 0)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_when_items_is_not_a_list(self) -> None:
        """Returns (None, None) when items is present but malformed."""
        obj_id, obj_type = _extract_object_info('{"items": "not-a-list"}', 0)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_for_non_object_json_body(self) -> None:
        """Returns (None, None) when body JSON is not an object."""
        obj_id, obj_type = _extract_object_info("[]", 0)

        assert obj_id is None
        assert obj_type is None

    def test_returns_none_for_non_object_item(self) -> None:
        """Returns (None, None) when selected item is not an object."""
        obj_id, obj_type = _extract_object_info('{"items": [1]}', 0)

        assert obj_id is None
        assert obj_type is None

    def test_handles_missing_type(self) -> None:
        """Returns None for type when not present."""
        body = '{"items": [{"id": "src1"}]}'

        obj_id, obj_type = _extract_object_info(body, 0)

        assert obj_id == "src1"
        assert obj_type is None


class TestExtractFieldValue:
    """Tests for _extract_field_value helper."""

    def test_extracts_nested_field_value(self) -> None:
        """Extracts value from nested field path."""
        body = '{"items": [{"tcpjson": {"connections": [{"host": "localhost", "port": 514}]}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["connections", "0", "port"])

        # Returns parent of the final path element
        assert value == {"host": "localhost", "port": 514}

    def test_extracts_type_specific_field(self) -> None:
        """Extracts value when field is directly under type field."""
        body = '{"items": [{"syslog": {"host": "127.0.0.1", "port": 514}}]}'

        value = _extract_field_value(body, 0, "syslog", ["host"])

        assert value == {"host": "127.0.0.1", "port": 514}

    def test_extracts_without_type_field(self) -> None:
        """Extracts value when type_field is None."""
        body = '{"items": [{"config": {"setting": "value"}}]}'

        value = _extract_field_value(body, 0, None, ["config", "setting"])

        assert value == {"setting": "value"}

    def test_returns_none_for_none_body(self) -> None:
        """Returns None when body is None."""
        value = _extract_field_value(None, 0, "tcpjson", ["host"])

        assert value is None

    def test_returns_none_for_invalid_json(self) -> None:
        """Returns None for invalid JSON."""
        value = _extract_field_value("not json", 0, "tcpjson", ["host"])

        assert value is None

    def test_returns_none_for_out_of_range_index(self) -> None:
        """Returns None when index is out of range."""
        body = '{"items": [{"id": "src1"}]}'

        value = _extract_field_value(body, 10, "tcpjson", ["host"])

        assert value is None

    def test_returns_none_for_non_object_json_body(self) -> None:
        """Returns None when body JSON is not an object."""
        value = _extract_field_value("[]", 0, "tcpjson", ["host"])

        assert value is None

    def test_returns_none_for_non_object_item(self) -> None:
        """Returns None when selected item is not an object."""
        value = _extract_field_value('{"items": [1]}', 0, "tcpjson", ["host"])

        assert value is None

    def test_returns_none_for_missing_type_field(self) -> None:
        """Returns None when type field doesn't exist in item."""
        body = '{"items": [{"syslog": {"host": "localhost"}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["host"])

        # Falls back to item since tcpjson not in item
        assert value == {"syslog": {"host": "localhost"}}

    def test_returns_none_for_missing_field_path(self) -> None:
        """Returns None when field path doesn't exist."""
        body = '{"items": [{"tcpjson": {"host": "localhost"}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["connections", "0", "port"])

        assert value is None

    def test_handles_empty_field_path(self) -> None:
        """Returns type-specific field when path is empty."""
        body = '{"items": [{"tcpjson": {"host": "localhost"}}]}'

        value = _extract_field_value(body, 0, "tcpjson", [])

        assert value == {"host": "localhost"}

    def test_navigates_list_index(self) -> None:
        """Correctly navigates list indices in path."""
        body = '{"items": [{"tcpjson": {"connections": [{"a": 1}, {"b": 2}]}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["connections", "1", "b"])

        assert value == {"b": 2}

    def test_returns_none_for_list_index_out_of_range(self) -> None:
        """Returns None when list index is out of range."""
        body = '{"items": [{"tcpjson": {"connections": [{"a": 1}]}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["connections", "5", "a"])

        assert value is None

    def test_returns_none_for_invalid_list_index(self) -> None:
        """Returns None when a list path segment cannot be parsed as an integer."""
        body = '{"items": [{"tcpjson": {"connections": [{"a": 1}]}}]}'

        value = _extract_field_value(body, 0, "tcpjson", ["connections", "nope", "a"])

        assert value is None


class TestFormatJsonValue:
    """Tests for _format_json_value helper."""

    def test_formats_dict(self) -> None:
        """Formats dict as indented JSON."""
        value = {"key": "value", "num": 42}

        result = _format_json_value(value)

        assert '"key": "value"' in result
        assert '"num": 42' in result

    def test_formats_list(self) -> None:
        """Formats list as JSON array."""
        value = [1, 2, 3]

        result = _format_json_value(value)

        assert result == "[\n  1,\n  2,\n  3\n]"

    def test_formats_string(self) -> None:
        """Formats string with quotes."""
        value = "test string"

        result = _format_json_value(value)

        assert result == '"test string"'

    def test_truncates_long_values(self) -> None:
        """Truncates values exceeding max_length."""
        value = {"long_key": "x" * 1000}

        result = _format_json_value(value, max_length=100)

        assert len(result) == 100
        assert result.endswith("...")

    def test_handles_non_json_serializable(self) -> None:
        """Falls back to str() for non-serializable values."""
        value: Any = object()

        result = _format_json_value(value)

        assert "<object object at" in result


class TestBuildUserFriendlyMessage:
    """Tests for _build_user_friendly_message helper."""

    def test_missing_field_error(self) -> None:
        """Builds message for missing field error."""
        ctx = ErrorMessageContext(
            resource_type="sources",
            group_id="default",
            object_id="my-source",
            object_type="tcpjson",
            type_field="tcpjson",
            field_path=["connections", "0", "output"],
            error_msg="Field required",
            error_type="missing",
        )

        message = _build_user_friendly_message(ctx)

        assert "default" in message
        assert "tcpjson source" in message
        assert '"my-source"' in message
        assert '"connections.0"' in message
        assert 'missing the required "output"' in message

    def test_type_error(self) -> None:
        """Builds message for type error."""
        ctx = ErrorMessageContext(
            resource_type="destinations",
            group_id="workers",
            object_id="dest1",
            object_type="splunk",
            type_field="splunk",
            field_path=["port"],
            error_msg="Input should be a valid integer",
            error_type="int_type",
        )

        message = _build_user_friendly_message(ctx)

        assert "workers" in message
        assert "splunk destination" in message
        assert '"dest1"' in message
        assert "invalid type" in message

    def test_other_error_type(self) -> None:
        """Builds message for other error types."""
        ctx = ErrorMessageContext(
            resource_type="pipelines",
            group_id="edge-fleet",
            object_id="pipeline1",
            object_type=None,
            type_field="functions",
            field_path=["0", "conf"],
            error_msg="Extra fields not permitted",
            error_type="extra_forbidden",
        )

        message = _build_user_friendly_message(ctx)

        assert "edge-fleet" in message
        assert "pipeline" in message
        assert '"pipeline1"' in message
        assert "inconsistent with the SDK" in message

    def test_no_object_id(self) -> None:
        """Builds message when object_id is None."""
        ctx = ErrorMessageContext(
            resource_type="sources",
            group_id="default",
            object_id=None,
            object_type="syslog",
            type_field="syslog",
            field_path=["host"],
            error_msg="Field required",
            error_type="missing",
        )

        message = _build_user_friendly_message(ctx)

        assert "a syslog source" in message

    def test_no_object_type(self) -> None:
        """Builds message when object_type is None."""
        ctx = ErrorMessageContext(
            resource_type="breakers",
            group_id="default",
            object_id="breaker1",
            object_type=None,
            type_field=None,
            field_path=["rules"],
            error_msg="Field required",
            error_type="missing",
        )

        message = _build_user_friendly_message(ctx)

        # When object_type is None, just the object_id is shown
        assert '"breaker1"' in message

    def test_empty_field_path(self) -> None:
        """Builds message when field_path is empty."""
        ctx = ErrorMessageContext(
            resource_type="lookups",
            group_id="default",
            object_id="lookup1",
            object_type="file",
            type_field="file",
            field_path=[],
            error_msg="Invalid configuration",
            error_type="value_error",
        )

        message = _build_user_friendly_message(ctx)

        assert '"file"' in message


class TestParseValidationError:
    """Tests for parse_validation_error function."""

    def test_parses_single_error(self) -> None:
        """Parses a single validation error."""

        class TestModel(BaseModel):
            name: str
            value: int

        with pytest.raises(ValidationError) as exc_info:
            TestModel.model_validate({"name": "test"})

        details = parse_validation_error(exc_info.value)

        assert len(details) == 1
        assert details[0].error_type == "missing"
        assert "value" in details[0].field_path

    def test_parses_multiple_errors(self) -> None:
        """Parses multiple validation errors."""

        class TestModel(BaseModel):
            name: str
            value: int
            count: int

        with pytest.raises(ValidationError) as exc_info:
            TestModel.model_validate({})

        details = parse_validation_error(exc_info.value)

        assert len(details) == 3
        error_types = {d.error_type for d in details}
        assert error_types == {"missing"}

    def test_parses_nested_location(self) -> None:
        """Parses errors with nested location paths."""

        class Inner(BaseModel):
            port: int

        class Outer(BaseModel):
            inner: Inner

        with pytest.raises(ValidationError) as exc_info:
            Outer(inner={"port": "not-an-int"})

        details = parse_validation_error(exc_info.value)

        assert len(details) == 1
        assert "inner" in details[0].field_path
        assert "int" in details[0].error_type

    def test_parses_error_with_type_field_only(self) -> None:
        """Parses error with object type field but no additional path.

        This covers the branch where parsed.object_type_field is truthy
        but field_path_str is empty.
        """
        # Create a mock error with location that has type field but no further path
        mock_error = MagicMock(spec=ValidationError)
        mock_error.errors.return_value = [
            {
                "loc": ("body", "items", 0, "tcpjson"),  # Type field with no path after
                "msg": "Invalid configuration",
                "type": "value_error",
                "input": {},
            }
        ]

        details = parse_validation_error(mock_error)

        assert len(details) == 1
        # When type field exists but no path, field_path should just be the type field
        assert details[0].field_path == "tcpjson"
        assert details[0].object_type == "tcpjson"

    def test_parses_error_with_type_field_and_path(self) -> None:
        """Parses error with both object type field and additional path.

        This covers the branch where both parsed.object_type_field and
        field_path_str are truthy, resulting in concatenation.
        """
        mock_error = MagicMock(spec=ValidationError)
        mock_error.errors.return_value = [
            {
                "loc": ("body", "items", 0, "tcpjson", "host"),  # Type field with path
                "msg": "Field required",
                "type": "missing",
                "input": None,
            }
        ]

        details = parse_validation_error(mock_error)

        assert len(details) == 1
        # When both type field and path exist, they should be concatenated
        assert details[0].field_path == "tcpjson.host"
        assert details[0].object_type == "tcpjson"

    def test_parses_error_without_type_field(self) -> None:
        """Parses error without object type field.

        This covers the branch where object_type_field is None,
        skipping both if and elif branches in field path construction.
        """
        mock_error = MagicMock(spec=ValidationError)
        mock_error.errors.return_value = [
            {
                "loc": (),  # Empty location - no type field or path
                "msg": "Invalid value",
                "type": "value_error",
                "input": None,
            }
        ]

        details = parse_validation_error(mock_error)

        assert len(details) == 1
        # When no type field exists, field_path should be empty
        assert not details[0].field_path
        assert details[0].object_type is None


class TestFormatValidationErrorResponse:
    """Tests for format_validation_error_response function."""

    def test_formats_complete_response(self) -> None:
        """Formats a complete error response with all fields."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="tcpjson",
                field_path="tcpjson.connections.0.output",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "tcpjson", "connections", "0", "output"),
            )
        ]
        body = '{"items": [{"id": "src1", "type": "tcpjson", "tcpjson": {"connections": [{"host": "localhost"}]}}]}'

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        assert result["status"] == "validation_error"
        assert "message" in result
        assert result["product"] == "stream"
        assert result["group_id"] == "default"
        assert result["resource_type"] == "sources"
        assert len(result["errors"]) == 1
        assert "resolution" in result

    def test_formats_response_without_body(self) -> None:
        """Formats response when body is None."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="syslog",
                field_path="syslog.host",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "syslog", "host"),
            )
        ]

        result = format_validation_error_response(
            resource_type="sources",
            product="edge",
            group_id="fleet1",
            body=None,
            validation_errors=validation_errors,
        )

        assert result["status"] == "validation_error"
        assert result["product"] == "edge"
        assert len(result["errors"]) == 1

    def test_formats_response_with_multiple_errors(self) -> None:
        """Formats response with multiple validation errors."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="tcpjson",
                field_path="tcpjson.host",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "tcpjson", "host"),
            ),
            ValidationErrorDetails(
                object_index=1,
                object_type="syslog",
                field_path="syslog.port",
                error_type="int_type",
                error_message="Input should be a valid integer",
                raw_location=("body", "items", 1, "syslog", "port"),
            ),
        ]

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="workers",
            body=None,
            validation_errors=validation_errors,
        )

        assert len(result["errors"]) == 2
        # Primary message should be from first error
        assert result["message"] is not None

    def test_collapses_repeated_schema_errors_without_repeating_large_values(self) -> None:
        """The same schema drift across many nodes should produce one compact counted error."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=index,
                object_type="aws",
                field_path="aws.enabled",
                error_type="bool_type",
                error_message="Input should be a valid boolean",
                raw_location=("body", "items", index, "aws", "enabled"),
            )
            for index in range(13)
        ]
        body = json.dumps(
            {
                "items": [
                    {
                        "id": f"node-{index}",
                        "type": "edge",
                        "aws": {"enabled": "unknown", "tags": {"instance": f"node-{index}"}},
                    }
                    for index in range(13)
                ]
            }
        )

        result = format_validation_error_response(
            resource_type="nodes",
            product="edge",
            group_id="(product)",
            body=body,
            validation_errors=validation_errors,
        )

        assert result["error_count"] == 13
        assert result["unique_error_count"] == 1
        assert result["message"] == ("13 node records failed SDK validation for 'aws.enabled': Input should be a valid boolean")
        assert result["errors"] == [
            {
                "message": "13 node records failed SDK validation for 'aws.enabled': Input should be a valid boolean",
                "object_id": None,
                "object_type": "edge",
                "field": "aws.enabled",
                "error_type": "bool_type",
                "occurrence_count": 13,
            }
        ]

    def test_includes_actual_value_and_help(self) -> None:
        """Includes actual_value and help text when field value is found."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="tcpjson",
                field_path="tcpjson.connections.0.output",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "tcpjson", "connections", "0", "output"),
            )
        ]
        body = '{"items": [{"id": "src1", "type": "tcpjson", "tcpjson": {"connections": [{"host": "localhost"}]}}]}'

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        error_entry = result["errors"][0]
        assert "actual_value" in error_entry
        assert "help" in error_entry
        assert "Cribl UI" in error_entry["help"]

    def test_redacts_sensitive_values_in_actual_value(self) -> None:
        """Redacts sensitive sibling fields before returning actual_value."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="tcpjson",
                field_path="tcpjson.connections.0.output",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "tcpjson", "connections", "0", "output"),
            )
        ]
        body = json.dumps(
            {
                "items": [
                    {
                        "id": "src1",
                        "type": "tcpjson",
                        "tcpjson": {
                            "connections": [
                                {
                                    "host": "localhost",
                                    "password": "super-secret-password",
                                    "apiKey": "api-key-secret",
                                    "privateKey": "private-key-secret",
                                    "nested": {"token": "token-secret", "safe": "kept"},
                                    "headers": [{"name": "Authorization", "secret": "header-secret"}],
                                }
                            ]
                        },
                    }
                ]
            }
        )

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        actual_value = result["errors"][0]["actual_value"]
        redacted = json.loads(actual_value)
        assert redacted["host"] == "localhost"
        assert redacted["password"] == "[REDACTED]"
        assert redacted["apiKey"] == "[REDACTED]"
        assert redacted["privateKey"] == "[REDACTED]"
        assert redacted["nested"] == {"token": "[REDACTED]", "safe": "kept"}
        assert redacted["headers"] == [{"name": "Authorization", "secret": "[REDACTED]"}]
        assert "super-secret-password" not in actual_value
        assert "api-key-secret" not in actual_value
        assert "private-key-secret" not in actual_value
        assert "token-secret" not in actual_value
        assert "header-secret" not in actual_value

    @pytest.mark.parametrize(
        "field_name",
        [
            "api_keys",
            "auth",
            "authKey",
            "accessKey",
            "awsSecretKey",
            "SQSAwsSecretKey",
            "workspaceKey",
            "connectionString",
            "privKey",
            "secretKey",
            "clientSecretParamValue",
            "keytab",
            "pem",
            "authTokensExt",
            "authRequestHeaders",
            "authRequestParams",
            "oauthHeaders",
            "oauthParams",
            "authentication",
            "bearer",
            "clientCredentials",
            "cookies",
            "passwordHash",
            "passwords",
            "private_keys",
            "sessionId",
            "tokens",
        ],
    )
    def test_redacts_sensitive_field_name_variants(self, field_name: str) -> None:
        """Redacts common singular, plural, and normalized secret field names."""
        redacted = _redact_sensitive_values({field_name: "sensitive-value", "safe": "kept"})

        assert redacted == {field_name: "[REDACTED]", "safe": "kept"}

    def test_redacts_cribl_credential_keys_in_actual_value(self) -> None:
        """Redacts Cribl-specific credential keys while keeping non-sensitive diagnostics readable."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="s3",
                field_path="s3.bucket",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "s3", "bucket"),
            )
        ]
        canaries = {
            "awsSecretKey": "CANARY_AWS_SECRET_KEY",
            "SQSAwsSecretKey": "CANARY_SQS_AWS_SECRET_KEY",
            "privKey": "CANARY_SNMP_PRIV_KEY",
            "authKey": "CANARY_SNMP_AUTH_KEY",
            "connectionString": "CANARY_AZURE_CONN_STRING",
            "secretKey": "CANARY_SECRET_KEY",
            "accessKey": "CANARY_ACCESS_KEY",
            "workspaceKey": "CANARY_WORKSPACE_KEY",
            "clientSecretParamValue": "CANARY_CLIENT_SECRET_PARAM",
            "keytab": "CANARY_KEYTAB",
            "pem": "CANARY_PEM",
        }
        body = json.dumps(
            {
                "items": [
                    {
                        "id": "dest-1",
                        "type": "s3",
                        "s3": {
                            "host": "s3.example.test",
                            "port": 443,
                            "authType": "manual",
                            "keyExpr": "event.key",
                            "metadataKeys": ["env"],
                            **canaries,
                        },
                    }
                ]
            }
        )

        result = format_validation_error_response(
            resource_type="destinations",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        actual_value = result["errors"][0]["actual_value"]
        for secret in canaries.values():
            assert secret not in actual_value
        assert '"host": "s3.example.test"' in actual_value
        assert '"port": 443' in actual_value
        assert '"authType": "manual"' in actual_value
        assert '"keyExpr": "event.key"' in actual_value
        assert '"metadataKeys"' in actual_value

    def test_redacts_parent_key_stripped_scalar_and_list_values(self) -> None:
        """Redacts scalar and list values extracted from under sensitive parent keys."""
        scalar_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="auth",
                field_path="auth",
                error_type="dict_type",
                error_message="Input should be a valid dictionary",
                raw_location=("body", "items", 0, "auth"),
            )
        ]
        scalar_body = json.dumps({"items": [{"id": "src-auth", "type": "http", "auth": "CANARY_SCALAR_AUTH"}]})

        scalar_result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=scalar_body,
            validation_errors=scalar_errors,
        )
        scalar_actual = scalar_result["errors"][0]["actual_value"]
        assert "CANARY_SCALAR_AUTH" not in scalar_actual
        assert json.loads(scalar_actual) == "[REDACTED]"

        list_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="http",
                field_path="http.authTokens.1",
                error_type="string_type",
                error_message="Input should be a valid string",
                raw_location=("body", "items", 0, "http", "authTokens", 1),
            )
        ]
        list_body = json.dumps(
            {
                "items": [
                    {
                        "id": "src-http",
                        "type": "http",
                        "http": {"authTokens": ["CANARY_TOKEN_0", "CANARY_TOKEN_1"]},
                    }
                ]
            }
        )

        list_result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=list_body,
            validation_errors=list_errors,
        )
        list_actual = list_result["errors"][0]["actual_value"]
        assert "CANARY_TOKEN_0" not in list_actual
        assert "CANARY_TOKEN_1" not in list_actual
        assert json.loads(list_actual) == ["[REDACTED]", "[REDACTED]"]

    def test_non_present_union_type_field_does_not_over_redact_item(self) -> None:
        """Only treat type_field as a traversed sensitive key when it exists in item."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="auth",
                field_path="auth.host",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "auth", "host"),
            )
        ]
        body = json.dumps({"items": [{"id": "src-1", "type": "http", "port": 8080, "apiKey": "CANARY_KEY"}]})

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )
        redacted = json.loads(result["errors"][0]["actual_value"])
        assert redacted == {"id": "src-1", "type": "http", "port": 8080, "apiKey": "[REDACTED]"}
        assert "CANARY_KEY" not in result["errors"][0]["actual_value"]

    def test_uses_default_message_when_no_errors(self) -> None:
        """Uses default message when validation_errors list is empty."""
        result = format_validation_error_response(
            resource_type="pipelines",
            product="stream",
            group_id="default",
            body=None,
            validation_errors=[],
        )

        assert "could not validate" in result["message"]
        assert result["errors"] == []

    def test_handles_error_without_object_index(self) -> None:
        """Handles errors where object_index is None (no items array)."""
        validation_errors = [
            ValidationErrorDetails(
                object_index=None,  # No object index
                object_type=None,
                field_path="config.setting",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "config", "setting"),  # No items array
            )
        ]

        result = format_validation_error_response(
            resource_type="pipelines",
            product="stream",
            group_id="default",
            body='{"config": {}}',
            validation_errors=validation_errors,
        )

        assert result["status"] == "validation_error"
        # object_id and object_type should be None when index is None
        error_entry = result["errors"][0]
        assert error_entry["object_id"] is None
        assert error_entry["object_type"] is None
        # actual_value should not be present when object_index is None
        assert "actual_value" not in error_entry

    def test_parses_body_at_most_once_for_multiple_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Parses the response body only once across many validation errors."""
        loads_spy = MagicMock(wraps=json.loads)
        monkeypatch.setattr("snc_cribl_mcp.operations.validation_errors.json.loads", loads_spy)

        validation_errors = [
            ValidationErrorDetails(
                object_index=0,
                object_type="tcpjson",
                field_path="tcpjson.connections.0.output",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 0, "tcpjson", "connections", 0, "output"),
            ),
            ValidationErrorDetails(
                object_index=1,
                object_type="syslog",
                field_path="syslog.port",
                error_type="int_type",
                error_message="Input should be a valid integer",
                raw_location=("body", "items", 1, "syslog", "port"),
            ),
            ValidationErrorDetails(
                object_index=2,
                object_type="http",
                field_path="http.host",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", 2, "http", "host"),
            ),
        ]
        body = json.dumps(
            {
                "items": [
                    {
                        "id": "src-0",
                        "type": "tcpjson",
                        "tcpjson": {"connections": [{"host": "localhost", "apiKey": "secret-val"}]},
                    },
                    {"name": "src-1", "type": "syslog", "syslog": {"port": "bad-port"}},
                    {"_id": "src-2", "type": "http", "http": {"port": 8080}},
                ]
            }
        )

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        assert loads_spy.call_count == 1
        assert result["error_count"] == 3
        assert result["unique_error_count"] == 3
        assert [entry["object_id"] for entry in result["errors"]] == ["src-0", "src-1", "src-2"]
        assert [entry["object_type"] for entry in result["errors"]] == ["tcpjson", "syslog", "http"]
        assert "[REDACTED]" in result["errors"][0]["actual_value"]
        assert "secret-val" not in result["errors"][0]["actual_value"]
        assert '"port": "bad-port"' in result["errors"][1]["actual_value"]
        assert '"port": 8080' in result["errors"][2]["actual_value"]

    def test_does_not_parse_body_when_none_or_no_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Avoids calling json.loads when body is None/empty or validation_errors is empty."""
        loads_spy = MagicMock(wraps=json.loads)
        monkeypatch.setattr("snc_cribl_mcp.operations.validation_errors.json.loads", loads_spy)

        sample_error = ValidationErrorDetails(
            object_index=0,
            object_type="syslog",
            field_path="syslog.host",
            error_type="missing",
            error_message="Field required",
            raw_location=("body", "items", 0, "syslog", "host"),
        )

        format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=None,
            validation_errors=[sample_error],
        )
        format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body="",
            validation_errors=[sample_error],
        )
        format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body='{"items": [{"id": "src-0"}]}',
            validation_errors=[],
        )

        assert loads_spy.call_count == 0

    @pytest.mark.parametrize(
        ("body", "object_index"),
        [
            ("not valid json", 0),
            ("[]", 0),
            ('{"other": [{"id": "src-0"}]}', 0),
            ('{"items": "not-a-list"}', 0),
            ('{"items": [{"id": "src-0"}]}', 5),
            ('{"items": [{"id": "src-0"}]}', -1),
            ('{"items": [123]}', 0),
        ],
    )
    def test_handles_malformed_or_unmatched_bodies_with_single_parse(
        self,
        monkeypatch: pytest.MonkeyPatch,
        body: str,
        object_index: int,
    ) -> None:
        """Handles invalid/malformed bodies and invalid indices gracefully with a single parse."""
        loads_spy = MagicMock(wraps=json.loads)
        monkeypatch.setattr("snc_cribl_mcp.operations.validation_errors.json.loads", loads_spy)

        validation_errors = [
            ValidationErrorDetails(
                object_index=object_index,
                object_type="syslog",
                field_path="syslog.host",
                error_type="missing",
                error_message="Field required",
                raw_location=("body", "items", object_index, "syslog", "host"),
            ),
            ValidationErrorDetails(
                object_index=object_index,
                object_type="syslog",
                field_path="syslog.port",
                error_type="int_type",
                error_message="Input should be a valid integer",
                raw_location=("body", "items", object_index, "syslog", "port"),
            ),
        ]

        result = format_validation_error_response(
            resource_type="sources",
            product="stream",
            group_id="default",
            body=body,
            validation_errors=validation_errors,
        )

        assert loads_spy.call_count == 1
        assert result["status"] == "validation_error"
        assert result["error_count"] == 2
        assert result["unique_error_count"] == 2
        for entry in result["errors"]:
            assert entry["object_id"] is None
            assert entry["object_type"] is None
            assert "actual_value" not in entry
            assert "help" not in entry


class _StrictGroupItem(BaseModel):
    """Strict model used to trigger a real Pydantic ValidationError with sensitive input values."""

    id: str


class _StrictGroupsBody(BaseModel):
    items: list[_StrictGroupItem]


class _StrictGroupsEnvelope(BaseModel):
    body: _StrictGroupsBody


class TestReportResponseValidationError:
    """Tests for shared ResponseValidationError formatting and MCP notification redaction."""

    async def test_report_redacts_secrets_from_ctx_error_and_preserves_diagnostics(self) -> None:
        """MCP error notifications must omit raw secrets while keeping actionable context."""
        secrets = {
            "apiKey": "CANARY-APIKEY-111",
            "password": "CANARY-PASSWORD-222",
            "token": "CANARY-TOKEN-333",
            "secret": "CANARY-SECRET-444",
            "privateKey": "CANARY-PRIVKEY-555",
        }
        raw_payload = {"items": [{"type": "tcpjson", **secrets}]}
        raw_body = json.dumps(raw_payload)

        with pytest.raises(ValidationError) as exc_info:
            _StrictGroupsEnvelope.model_validate({"body": raw_payload})
        pydantic_err = exc_info.value

        # Confirm the raw ResponseValidationError string actually contains canary secrets.
        exc = ResponseValidationError(
            "Response validation failed",
            httpx.Response(200, request=httpx.Request("GET", "https://cribl.example/api/v1/products/stream/groups")),
            pydantic_err,
            body=raw_body,
        )
        exc.__cause__ = pydantic_err
        assert any(secret_val in str(exc) for secret_val in secrets.values())

        mock_ctx = MagicMock(spec=Context)
        mock_ctx.error = AsyncMock()

        result = await report_response_validation_error(
            mock_ctx,
            exc=exc,
            resource_type="sources",
            product="stream",
            group_id="prod-group",
        )

        assert result["status"] == "validation_error"
        assert result["product"] == "stream"
        assert result["group_id"] == "prod-group"
        assert result["resource_type"] == "sources"
        actual_value = result["errors"][0]["actual_value"]
        assert "[REDACTED]" in actual_value

        mock_ctx.error.assert_awaited_once()
        logged_message = mock_ctx.error.call_args.args[0]
        assert "sources" in logged_message
        assert "stream" in logged_message
        assert "prod-group" in logged_message
        assert "id" in logged_message
        for secret_val in secrets.values():
            assert secret_val not in logged_message
            assert secret_val not in actual_value

    def test_format_response_validation_error_handles_non_validation_cause(self) -> None:
        """Non-ValidationError causes produce a safe default summary without leaking exception text."""
        exc = ResponseValidationError(
            "Validation failed with CANARY-RAW-EXC",
            httpx.Response(200, request=httpx.Request("GET", "https://cribl.example/api/v1/packs")),
            RuntimeError("CANARY-CAUSE-SECRET"),
            body='{"apiKey": "CANARY-BODY-SECRET"}',
        )

        response = format_response_validation_error(
            exc=exc,
            resource_type="packs",
            product="packs",
            group_id="leader",
        )
        log_message = format_validation_error_log_message(response)

        assert response["status"] == "validation_error"
        assert response["errors"] == []
        assert "packs" in log_message
        assert "leader" in log_message
        assert "CANARY-RAW-EXC" not in log_message
        assert "CANARY-CAUSE-SECRET" not in log_message
        assert "CANARY-BODY-SECRET" not in log_message

    async def test_list_packs_validation_error_redacts_cribl_canary_secrets_end_to_end(self, tmp_path: Path) -> None:
        """End-to-end FastMCP list_packs call redacts Cribl secret keys on schema-invalid pack payloads."""
        mock_packs = {
            "count": 1,
            "items": [
                {
                    "id": "canary-pack",
                    "awsSecretKey": "CANARY_AWS_SECRET_KEY",
                    "connectionString": "CANARY_AZURE_CONN_STRING",
                    "privKey": "CANARY_SNMP_PRIV_KEY",
                    "authKey": "CANARY_SNMP_AUTH_KEY",
                }
            ],
        }
        canaries = (
            "CANARY_AWS_SECRET_KEY",
            "CANARY_AZURE_CONN_STRING",
            "CANARY_SNMP_PRIV_KEY",
            "CANARY_SNMP_AUTH_KEY",
        )

        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/auth/login"):
                return httpx.Response(
                    200,
                    json={"token": "mock-token", "forcePasswordChange": False},
                    request=request,
                )
            if request.url.path.endswith("/packs"):
                return httpx.Response(200, json=mock_packs, request=request)
            return httpx.Response(404, json={"message": f"Unhandled path: {request.url.path}"}, request=request)

        config_file = tmp_path / "config.toml"
        config_file.write_text(
            """
[leader]
url = "https://leader.example.test/api/v1"
username = "admin"
password = "login-pass"
""".strip(),
            encoding="utf-8",
        )

        original_path = config_module.CONFIG_PATH
        config_module.CONFIG_PATH = config_file
        config_module.clear_config_cache()
        mock_http_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        try:
            with (
                patch(
                    "snc_cribl_mcp.client.cribl_client.get_http_client",
                    new=AsyncMock(return_value=mock_http_client),
                ),
                patch(
                    "snc_cribl_mcp.client.token_manager.get_http_client",
                    new=AsyncMock(return_value=mock_http_client),
                ),
            ):
                async with Client(app) as client:
                    tool_result = await client.call_tool("list_packs", {})
        finally:
            await mock_http_client.aclose()
            config_module.CONFIG_PATH = original_path
            config_module.clear_config_cache()

        output_text = str(tool_result)
        assert "validation_error" in output_text
        assert "[REDACTED]" in output_text
        assert "canary-pack" in output_text
        for canary in canaries:
            assert canary not in output_text
