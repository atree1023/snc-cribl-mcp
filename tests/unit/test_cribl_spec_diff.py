"""Offline contract and command-line tests for the Cribl API change review."""

import json
from copy import deepcopy
from pathlib import Path
from typing import get_args

import pytest
from scripts.cribl_spec_diff.__main__ import main
from scripts.cribl_spec_diff.comparison import Report, compare
from scripts.cribl_spec_diff.impact import BY_ROUTE, CATALOG, mapping_warnings, route_key
from scripts.cribl_spec_diff.inputs import Object, Snapshot, git, revision
from scripts.cribl_spec_diff.markdown import markdown

from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations import packs, resource_actions

_SCHEMA = "#/components/schemas/"
_PIPELINE = "GET /pipelines"
_WRITE = "POST /pipelines"


def _ref(name: str) -> Object:
    return {"$ref": _SCHEMA + name}


def _json(schema: object) -> Object:
    return {"content": {"application/json": {"schema": schema}}}


def _get(schema: Object) -> Object:
    return {"responses": {"200": {"description": "Success", **_json(schema)}}}


def _doc() -> Object:
    return {
        "openapi": "3.1.0",
        "info": {"version": "4.test", "title": "Cribl"},
        "paths": {
            "/pipelines": {
                "get": _get(_ref("Page")),
                "post": {"requestBody": _json(_ref("Item")), "responses": {"201": {"description": "Created"}}},
            },
            "/health": {"get": _get({"type": "object"})},
        },
        "components": {
            "schemas": {
                "Page": {
                    "type": "object",
                    "properties": {"count": {"type": "integer"}, "items": {"type": "array", "items": _ref("Item")}},
                },
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "conf": _ref("Function"),
                        "children": {"type": "array", "items": _ref("Item")},
                    },
                    "required": ["conf", "id"],
                },
                "Function": {"type": "object", "properties": {"description": {"type": "string"}, "mode": {"enum": ["a", "b"]}}},
            }
        },
    }


def _snapshot(doc: Object) -> Snapshot:
    return Snapshot("test.yml", json.dumps(doc).encode())


def _diff(before: Object, after: Object) -> Report:
    return compare(_snapshot(before), _snapshot(after))


def _gate(tmp_path: Path, before: Object, after: Object, level: str = "breaking") -> int:
    old, new = tmp_path / "before.json", tmp_path / "after.json"
    old.write_bytes(_snapshot(before).data)
    new.write_bytes(_snapshot(after).data)
    outputs = ["--markdown", str(tmp_path / "report.md"), "--json", str(tmp_path / "report.json")]
    return main(["--files", str(old), str(new), *outputs, "--fail-on", level])


def test_review_map_tracks_the_checked_out_server() -> None:
    """Registration changes and missing sources or suggested tests must surface."""
    assert mapping_warnings() == []
    assert len(BY_ROUTE) == len(CATALOG)
    assert "get_config_deployment_job" not in CATALOG["POST /auth/login"].tools
    assert "list_sources" not in CATALOG["PATCH /system/inputs/{id}"].tools
    assert "list_sources" in CATALOG["GET /lib/jobs"].tools
    assert "create_edge_fleet" in CATALOG["POST /products/{product}/groups"].tools
    assert "commit_and_deploy_manifest" in CATALOG["POST /version/commit"].tools
    assert "GET /system/info" in CATALOG
    assert "push_config_git" not in CATALOG["GET /version"].tools


def test_review_map_matches_config_and_pack_routes() -> None:
    """A change in the server's HTTP resource registry should force a mapping review."""
    templates = {
        "list": "GET /{path}",
        "get": "GET /{path}/{{id}}",
        "create": "POST /{path}",
        "update": "PATCH /{path}/{{id}}",
        "append": "POST /{path}/{{id}}/append",
    }
    for resource in resource_actions.RESOURCE_SPECS.values():
        if resource.transport == "http":
            for action in resource.supported_actions:
                route = templates[action].format(path=resource.endpoint_path)
                assert CATALOG[route].transport == "direct HTTP"
    assert not any("/p/{pack}/system/settings" in op or "appscope-configs" in op for op in CATALOG)
    for endpoint in packs._KNOWLEDGE_ENDPOINTS.values():
        for suffix in ("", "/{id}"):
            review = CATALOG[f"GET /p/{{pack}}/{endpoint}{suffix}"]
            assert review.tools == ["get_pack"]
            assert review.transport == "direct HTTP"


@pytest.mark.parametrize(
    ("operation", "tool", "transport"),
    [
        ("GET /system/inputs", "list_sources", "direct HTTP"),
        ("GET /p/{packId}/system/inputs", "get_pack", "SDK"),
        ("GET /p/{pack}/pipelines/{pipeline}", "get_pack", "direct HTTP"),
        ("PATCH /routes/{routeId}", "copy_resource_config", "direct HTTP"),
        ("GET /system/lookups/{id}/content", "replicate_config_manifest", "direct HTTP"),
        ("GET /lib/vars", "list_variables", "direct HTTP"),
        ("POST /fleet-mappings", "replicate_fleet_mapping_ruleset", "direct HTTP"),
        ("GET /version/status", "get_manifest_git_status", "SDK"),
        ("PATCH /system/settings/conf", "replicate_system_settings", "direct HTTP"),
        ("GET /products/{product}/workers", "get_leader_overview", "SDK"),
    ],
)
def test_endpoint_ownership(operation: str, tool: str, transport: str) -> None:
    """Distinguish scoped Pack and group traffic and normalize template names."""
    review = BY_ROUTE[route_key(operation)]
    assert tool in review.tools
    assert review.transport == transport


def test_every_configurable_mapping_path_has_method_specific_coverage() -> None:
    """Track both Leader APIs independently, including the currently working v1 route."""
    paths = get_args(CriblConfig.model_fields["fleet_mapping_path"].annotation)
    assert set(paths) == {"/fleet-mappings", "/admin/products/edge/mappings"}
    for path in paths:
        template = path.replace("/edge/", "/{product}/")
        assert f"GET {template}" not in CATALOG
        for method in ("GET", "PATCH", "POST"):
            suffix = "" if method == "POST" else "/{id}"
            review = CATALOG[f"{method} {template}{suffix}"]
            assert review.transport == "direct HTTP"
            assert {"replicate_fleet_mapping_ruleset", "replicate_config_manifest"} <= set(review.tools)
            assert ("validate_config_manifest" in review.tools) == (method == "GET")


def test_transitive_dependencies_cycles_and_field_named_description() -> None:
    """Report the field once and link to its real consumers, including shared Pack data."""
    old = _doc()
    old["paths"]["/p/{pack}/pipelines"] = {"get": _get(_ref("Page"))}
    new = deepcopy(old)
    del new["components"]["schemas"]["Function"]["properties"]["description"]
    report = _diff(old, new)
    key = _SCHEMA + "Function"
    assert list(report.components) == [key]
    assert report.components[key].changes[0].location == "/properties/description"
    assert set(report.operations) == {_PIPELINE, _WRITE, "GET /p/{pack}/pipelines"}
    assert report.operations[_PIPELINE].components == {key: "breaking"}
    assert {"list_pipelines", "get_pack", "copy_resource_config"} <= set(report.summary["tools"])
    assert "tests/unit/test_pipeline_api.py" in report.summary["tests"]
    assert "list_sources" not in report.summary["tools"]
    assert not report.warnings


def test_enum_and_required_direction() -> None:
    """A tighter input can be a weaker signal for a reader of the same component."""
    old = _doc()
    new = deepcopy(old)
    schema = new["components"]["schemas"]["Function"]
    schema["properties"]["mode"]["enum"].remove("a")
    schema["required"] = ["mode"]
    report = _diff(old, new)
    assert report.operations[_WRITE].risk == "breaking"
    assert report.operations[_PIPELINE].risk == "review"
    assert report.summary["priority_operations"] == [_WRITE]
    assert report.summary["mapped_by_risk"] == {"breaking": 1, "review": 1}
    assert "tests/unit/test_pipeline_api.py" in report.summary["priority_tests"]
    changes = report.components[_SCHEMA + "Function"].changes
    assert {c.reason for c in changes} == {"new required input", "request enum narrowed"}
    assert changes[0].before == '"a"'
    reverse = _diff(new, old)
    assert reverse.operations[_PIPELINE].risk == "breaking"
    assert reverse.operations[_WRITE].risk != "breaking"


def test_numeric_enum_extension_is_not_narrowing() -> None:
    """Numeric enum changes observed in Cribl follow the same rules as strings."""
    old = _doc()
    old["components"]["schemas"]["Function"]["properties"]["mode"]["enum"] = [1, 2]
    new = deepcopy(old)
    new["components"]["schemas"]["Function"]["properties"]["mode"]["enum"].append(3)
    report = _diff(old, new)
    assert report.operations[_WRITE].risk != "breaking"
    assert report.operations[_PIPELINE].risk == "review"


@pytest.mark.parametrize("keyword", ["enum", "const"])
@pytest.mark.parametrize(
    ("before", "after", "same"),
    [
        (1, 1.0, True),
        (-0.0, 0, True),
        ({"nested": [1, -2.0]}, {"nested": [1.0, -2]}, True),
        (1, True, False),
        ({"nested": [False]}, {"nested": [0]}, False),
        (1.25, 1, False),
        ("1", 1.0, False),
    ],
)
def test_schema_literal_equality_preserves_json_types(
    keyword: str, before: object, after: object, tmp_path: Path, *, same: bool
) -> None:
    """Numerically equal JSON values match, including nested values. Booleans remain distinct."""
    old, new = _doc(), _doc()
    for doc, value in ((old, before), (new, after)):
        doc["components"]["schemas"]["Item"]["properties"]["value"] = {keyword: [value] if keyword == "enum" else value}
    report = _diff(old, new)
    assert bool(report.operations) is not same
    assert _gate(tmp_path, old, new) == int(not same)


def test_moving_a_numeric_enum_to_a_reference_uses_json_equality(tmp_path: Path) -> None:
    """Reference comparisons and direct set differences must agree on numeric equivalence."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": [1, 2.0, {"id": 3}]})
    new = deepcopy(old)
    new["components"]["schemas"]["Choices"] = {"enum": [{"id": 3.0}, 2, 1.0]}
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Choices"))
    assert _gate(tmp_path, old, new) == 0
    new["components"]["schemas"]["Choices"]["enum"][-1] = True
    assert _gate(tmp_path, old, new) == 1


def test_parameter_merging_order_and_component_references() -> None:
    """Only inherited inputs affect operations without overrides."""
    old = _doc()
    param = {"in": "query", "name": "limit", "schema": {"type": "integer"}}
    old["components"]["parameters"] = {"Limit": param}
    item = old["paths"]["/pipelines"]
    item["parameters"] = [{"$ref": "#/components/parameters/Limit"}]
    item["post"]["parameters"] = [deepcopy(param)]
    new = deepcopy(old)
    new["components"]["parameters"]["Limit"]["required"] = True
    report = _diff(old, new)
    assert list(report.operations) == [_PIPELINE]
    assert report.operations[_PIPELINE].risk == "breaking"
    removed = _diff(old, {**old, "paths": {"/pipelines": {"get": item["get"]}}})
    assert removed.operations[_PIPELINE].changes[0].location == "/parameters/query:limit"
    assert removed.operations[_PIPELINE].risk == "breaking"


def test_changing_response_envelope_and_status() -> None:
    """Counted to direct responses and HTTP code changes both reach the review."""
    old = _doc()
    new = deepcopy(old)
    new["paths"]["/pipelines"]["get"] = _get(_ref("Item"))
    new["paths"]["/pipelines"]["post"]["responses"] = {"204": {"description": "No body"}}
    report = _diff(old, new)
    assert report.operations[_PIPELINE].risk == "breaking"
    assert report.operations[_WRITE].risk == "breaking"
    assert {c.location for c in report.operations[_WRITE].changes} == {"/responses/201", "/responses/204"}
    assert "/responses/200/content/application~1json/schema/$ref" in markdown([report], 0)


def test_normalized_order_and_documentation_only() -> None:
    """Order, examples and prose edits should not trigger a contract check."""
    old = _doc()
    op = old["paths"]["/pipelines"]["get"]
    op["parameters"] = [{"in": "query", "name": name} for name in ("offset", "limit")]
    old["components"]["schemas"]["Alternative"] = {"oneOf": [_ref("Item"), _ref("Function")]}
    new = deepcopy(old)
    new["paths"]["/pipelines"]["get"]["parameters"].reverse()
    new["components"]["schemas"]["Item"]["required"].reverse()
    new["components"]["schemas"]["Function"]["properties"]["mode"]["enum"].reverse()
    new["components"]["schemas"]["Alternative"]["oneOf"].reverse()
    new["paths"]["/health"]["get"]["summary"] = "Changed"
    new["components"]["examples"] = {"BigExample": {"value": "raw-example-value"}}
    new["info"]["version"] = "4.next"
    report = _diff(old, new)
    assert not report.operations
    assert not report.components
    assert report.documentation_only == ["#/components/examples/BigExample", "GET /health"]
    assert "raw-example-value" not in markdown([report], 0)
    assert report.after["version"] == "4.next"


def test_security_inheritance_and_generated_sdk_contracts() -> None:
    """A scheme change reaches secured methods and leaves explicit public health alone."""
    old = _doc()
    old["components"]["securitySchemes"] = {"bearerAuth": {"type": "http", "scheme": "bearer"}}
    old["security"] = [{"bearerAuth": []}]
    old["paths"]["/health"]["get"]["security"] = []
    new = deepcopy(old)
    new["components"]["securitySchemes"]["bearerAuth"]["scheme"] = "basic"
    new["paths"]["/pipelines"]["get"].update(
        {"operationId": "getAll", "x-speakeasy-pagination": {"type": "offsetLimit"}, "x-cribl-api-context": ["group"]}
    )
    report = _diff(old, new)
    assert set(report.operations) == {_PIPELINE, _WRITE}
    assert report.operations[_WRITE].components == {"#/components/securitySchemes/bearerAuth": "review"}
    assert len(report.operations[_PIPELINE].changes) == 3


def test_change_in_escaped_discriminator_target() -> None:
    """Discriminator-only references and escaped JSON pointers link back to endpoints."""
    old = _doc()
    old["components"]["schemas"]["a/b~c"] = {"type": "string"}
    old["components"]["schemas"]["Item"]["discriminator"] = {"propertyName": "kind", "mapping": {"test": _SCHEMA + "a~1b~0c"}}
    new = deepcopy(old)
    new["components"]["schemas"]["a/b~c"]["type"] = "integer"
    report = _diff(old, new)
    assert set(report.operations) == {_PIPELINE, _WRITE}
    assert not report.warnings


def test_method_change_and_uncharted_route() -> None:
    """A deploy method move should flag the active caller without hiding unknown APIs."""
    path = "/products/{product}/groups/{id}/deploy"
    old = _doc()
    old["paths"][path] = {"patch": _get({})}
    new = deepcopy(old)
    new["paths"][path] = {"post": _get({})}
    new["paths"]["/other"] = {"get": _get({})}
    report = _diff(old, new)
    moved = report.operations["PATCH " + path]
    assert moved.possible_replacement == "POST " + path
    assert moved.impact
    assert "deploy_group_config" in moved.impact.tools
    assert report.operations["GET /other"].impact is None
    assert "GET /other" in markdown([report], 0)
    assert "GET /system/info" in report.missing_from_both


def test_error_only_changes_have_shared_test_guidance() -> None:
    """A ubiquitous 403 addition need not trigger every endpoint's workflow tests."""
    old = _doc()
    new = deepcopy(old)
    for item in new["paths"].values():
        for op in item.values():
            op["responses"]["403"] = {"description": "Forbidden"}
    new["paths"]["/health"]["get"]["responses"]["403"].update(_json({"type": "string"}))
    report = _diff(old, new)
    assert report.summary["error_only"] == 3
    assert "tests/unit/test_error_sanitization.py" in report.summary["tests"]
    assert "tests/unit/test_pipelines.py" not in report.summary["tests"]
    assert markdown([report], 0).count("/responses/403") == 1
    assert "`/responses/403` added on 3 operations" in markdown([report], 0)


def test_shared_errors_are_separate_from_success_responses() -> None:
    """One error component change can reach many paths without changing their successful payloads."""
    old = _doc()
    old["components"]["schemas"]["Error"] = {"type": "object", "properties": {"status": {"type": "integer"}}}
    for item in old["paths"].values():
        for op in item.values():
            op["responses"]["5XX"] = _json(_ref("Error"))
    old["paths"]["/health"]["get"]["responses"]["200"] = _json(_ref("Error"))
    new = deepcopy(old)
    del new["components"]["schemas"]["Error"]["properties"]["status"]
    report = _diff(old, new)
    assert report.operations[_PIPELINE].error_only
    assert not report.operations["GET /health"].error_only
    assert report.summary["mapped_error_only"] == 2
    assert "tests/unit/test_leader_overview.py" in report.summary["tests"]
    assert "tests/unit/test_pipeline_api.py" not in report.summary["tests"]


def test_literal_defaults_and_boolean_schema_changes() -> None:
    """Names in literal values are data and OpenAPI 3.1 supports boolean schemas."""
    old = _doc()
    props = old["components"]["schemas"]["Item"]["properties"]
    props["payload"] = {"default": {"description": "before"}}
    props["extension"] = True
    new = deepcopy(old)
    new_props = new["components"]["schemas"]["Item"]["properties"]
    new_props["payload"]["default"]["description"] = "after"
    new_props["extension"] = False
    report = _diff(old, new)
    changes = report.components[_SCHEMA + "Item"].changes
    assert {c.location: c.risk for c in changes} == {
        "/properties/payload/default": "review",
        "/properties/extension": "breaking",
    }
    assert changes[1].after == '{"description":"after"}'


def test_reference_change_can_narrow_an_existing_enum() -> None:
    """Catch real-world transitions from a shared enum to a smaller inline set of options."""
    old = _doc()
    old["components"]["schemas"]["Mode"] = {"type": "string", "enum": ["a", "b"]}
    old["components"]["schemas"]["Item"]["properties"]["mode"] = _ref("Mode")
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["mode"] = {"type": "string", "enum": ["a"]}
    report = _diff(old, new)
    assert report.summary["priority_operations"] == [_WRITE]
    assert report.operations[_PIPELINE].risk == "review"
    assert "restricts accepted values" in markdown([report], 0)
    assert any(
        change.location.endswith("/mode/enum") and change.before == '"b"' and change.after is None
        for change in report.components[_SCHEMA + "Item"].changes
    )


@pytest.mark.parametrize("direction", ["inline-to-ref", "ref-to-inline", "ref-to-ref"])
def test_relocated_schema_still_compares_nested_fields(direction: str, tmp_path: Path) -> None:
    """A nested contract change must survive moving the definition to a different location."""
    old = _doc()
    new = deepcopy(old)
    for doc, kind, name, inline in (
        (old, "string", "Original", direction == "inline-to-ref"),
        (new, "integer", "Replacement", direction == "ref-to-inline"),
    ):
        schema = {"type": "object", "properties": {"value": {"type": kind}}}
        if not inline:
            doc["components"]["schemas"][name] = schema
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json(schema if inline else _ref(name))
    report = _diff(old, new)
    assert not report.warnings
    assert report.summary["priority_operations"] == [_WRITE]
    assert any(
        c.location.endswith("/properties/value/type") and c.risk == "breaking" for c in report.operations[_WRITE].changes
    )
    assert _gate(tmp_path, old, new) == 1


def test_parameter_changed_from_optional_ref_to_required_inline(tmp_path: Path) -> None:
    """Parameter identity stays the same while its required flag changes."""
    old = _doc()
    param = {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer"}}
    old["components"]["parameters"] = {"Limit": param}
    old["paths"]["/pipelines"]["parameters"] = [{"$ref": "#/components/parameters/Limit"}]
    new = deepcopy(old)
    new["paths"]["/pipelines"]["parameters"] = [{**param, "required": True}]
    report = _diff(old, new)
    for name in (_PIPELINE, _WRITE):
        assert any(
            c.location == "/parameters/query:limit/required" and c.risk == "breaking" for c in report.operations[name].changes
        )
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


def test_renamed_recursive_schemas_stop_at_back_edges_but_compare_sibling_paths() -> None:
    """A cycle guard must cover the active comparison only, including repeated uses of the same pair."""
    old = _doc()
    new = deepcopy(old)
    for doc, name, kind in ((old, "Before", "string"), (new, "After", "integer")):
        doc["components"]["schemas"][name] = {
            "type": "object",
            "properties": {"child": _ref(name), "value": {"type": kind}},
        }
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({"properties": {"first": _ref(name), "second": _ref(name)}})
    report = _diff(old, new)
    assert not report.warnings
    assert [c.location for c in report.operations[_WRITE].changes if c.reason == "type changed"] == [
        f"/requestBody/content/application~1json/schema/properties/{field}/properties/value/type"
        for field in ("first", "second")
    ]


def test_inline_to_nested_schema_ref_follows_alias_and_preserves_constraints(tmp_path: Path) -> None:
    """A path ID moved behind two references can gain a const constraint, as in Cribl 4.21."""
    old = _doc()
    param = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
    old["paths"]["/routes/{id}"] = {"get": {**_get({}), "parameters": [param]}}
    new = deepcopy(old)
    schemas = new["components"]["schemas"]
    schemas["Alias"] = _ref("Options/properties/routing~1table")
    schemas["Options"] = {"properties": {"routing/table": {"type": "string"}}}
    new["paths"]["/routes/{id}"]["get"]["parameters"][0]["schema"] = _ref("Alias")
    assert _gate(tmp_path, old, new) == 0
    schemas["Options"]["properties"]["routing/table"]["const"] = "default"
    report = _diff(old, new)
    assert not report.warnings
    assert report.summary["priority_operations"] == ["GET /routes/{id}"]
    assert any(c.location == "/parameters/path:id/schema/const" for c in report.operations["GET /routes/{id}"].changes)
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize("keyword", ["oneOf", "anyOf"])
@pytest.mark.parametrize("mixed", [False, True])
def test_removed_inline_request_alternative_is_breaking(keyword: str, tmp_path: Path, *, mixed: bool) -> None:
    """Removing an allowed request type narrows the contract for writers only."""
    old = _doc()
    kept = _ref("Function") if mixed else {"type": "integer"}
    old["components"]["schemas"]["Item"]["properties"]["input"] = {keyword: [{"type": "string"}, kept]}
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["input"][keyword] = [kept]
    report = _diff(old, new)
    assert report.summary["priority_operations"] == [_WRITE]
    [change] = report.components[_SCHEMA + "Item"].changes
    assert change.reason == "accepted schema branch removed"
    assert change.before == 'type="string"'
    assert change.after is None
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


@pytest.mark.parametrize("keyword", ["oneOf", "anyOf", "allOf"])
def test_inline_branch_documentation_cannot_reorder_types(keyword: str, tmp_path: Path) -> None:
    """Editing prose must not change which alternatives are compared against each other."""
    old = _doc()
    schema = {keyword: [{"description": "a", "type": "integer"}, {"description": "z", "type": "string"}]}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(schema)
    new = deepcopy(old)
    branches = new["paths"]["/pipelines"]["post"]["requestBody"]["content"]["application/json"]["schema"][keyword]
    branches[1]["description"] = "0"
    branches.reverse()
    report = _diff(old, new)
    assert not report.operations
    assert report.documentation_only == [_WRITE]
    assert _gate(tmp_path, old, new, "review") == 0


@pytest.mark.parametrize("key", ["const", "default", "enum", "properties"])
def test_branch_identity_preserves_data_named_like_documentation(key: str) -> None:
    """Reordering branches that differ only by payload data is a no-op."""
    old = _doc()
    branches = []
    for kind in ("integer", "string"):
        value = {"description": {"type": kind}}
        branches.append({key: [value] if key == "enum" else value})
    old["components"]["schemas"]["Item"]["oneOf"] = branches
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["oneOf"].reverse()
    report = _diff(old, new)
    assert not report.operations
    assert not report.components
    assert not report.documentation_only


def test_repeated_inline_alternatives_remain_distinct() -> None:
    """Matching normalized alternatives should not collapse duplicates."""
    old = _doc()
    old["components"]["schemas"]["Item"]["oneOf"] = [{"type": "string"}, {"type": "string"}]
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["oneOf"].pop()
    [change] = _diff(old, new).components[_SCHEMA + "Item"].changes
    assert change.location == "/oneOf/1"
    assert change.reason == "accepted schema branch removed"


@pytest.mark.parametrize("name", ["responses", "parameters", "properties", "content", "headers", "oneOf"])
def test_payload_property_names_are_not_openapi_containers(name: str, tmp_path: Path) -> None:
    """Fields named like OpenAPI containers still have ordinary schema keywords."""
    old = _doc()
    old["components"]["schemas"]["Page"]["properties"][name] = {"type": "string"}
    new = deepcopy(old)
    new["components"]["schemas"]["Page"]["properties"][name]["type"] = "integer"
    report = _diff(old, new)
    [change] = report.components[_SCHEMA + "Page"].changes
    assert change.reason == "type changed"
    assert report.summary["priority_operations"] == [_PIPELINE]
    assert _gate(tmp_path, old, new) == 1


def test_new_array_type_has_same_risk_as_scalar_type(tmp_path: Path) -> None:
    """A union of specific types also restricts a previously unconstrained input."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": ["string", "null"]})
    report = _diff(old, new)
    assert report.summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new) == 1
    moved = deepcopy(new)
    moved["components"]["schemas"]["Text"] = {"type": ["null", "string"]}
    moved["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Text"))
    assert _gate(tmp_path, new, moved) == 0


@pytest.mark.parametrize(
    ("original", "equivalent"),
    [
        ("string", ["string"]),
        ("integer", ["integer"]),
        ("number", ["integer", "number"]),
        (["number", "null"], ["null", "integer", "number"]),
    ],
)
def test_equivalent_type_spellings_do_not_change_contracts(original: object, equivalent: object, tmp_path: Path) -> None:
    """Schema types are a union, including the integer subset of number."""
    old, new = _doc(), _doc()
    for doc, kind in ((old, original), (new, equivalent)):
        props = doc["components"]["schemas"]["Item"]["properties"]
        props["value"] = {"type": kind}
        props["type"] = {"type": kind}
        alternatives = [{"type": kind}, {"type": "boolean"}]
        props["choice"] = {"oneOf": list(reversed(alternatives)) if doc is new else alternatives}
    assert not _diff(old, new).operations
    assert _gate(tmp_path, old, new, "review") == 0
    assert _gate(tmp_path, new, old, "review") == 0


def test_type_spelling_preserves_restrictions_and_literal_type_fields(tmp_path: Path) -> None:
    """Both removing null from a real union and changing a literal payload remain visible."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": ["string", "null"]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": "string"})
    assert _gate(tmp_path, old, new) == 1
    for doc, literal in ((old, "string"), (new, ["string"])):
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": [{"type": literal}]})
    assert _gate(tmp_path, old, new) == 1


def test_equivalent_reference_type_sibling_does_not_restrict_input(tmp_path: Path) -> None:
    """Equivalent schema types should not create an artificial allOf during alias resolution."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": "integer"})
    new = deepcopy(old)
    new["components"]["schemas"]["Count"] = {"type": ["integer"]}
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({**_ref("Count"), "type": "integer"})
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize("addressed", [False, True])
@pytest.mark.parametrize("transitive", [False, True])
def test_schema_definitions_only_affect_operations_using_them(tmp_path: Path, *, addressed: bool, transitive: bool) -> None:
    """A $defs entry has no effect until reached through a reference to its own pointer."""
    old = _doc()
    schemas = old["components"]["schemas"]
    schemas["Option"] = {"enum": ["a", "b"]}
    schemas["Item"]["$defs"] = {"Local": _ref("Option") if transitive else {"enum": ["a", "b"]}}
    if addressed:
        schemas["Item"]["properties"]["value"] = _ref("Item/$defs/Local")
    new = deepcopy(old)
    changed = new["components"]["schemas"]
    target = changed["Option"] if transitive else changed["Item"]["$defs"]["Local"]
    target["enum"].pop()
    report = _diff(old, new)
    assert not report.warnings
    assert report.summary["priority_operations"] == ([_WRITE] if addressed else [])
    assert bool(report.operations) is addressed
    assert _gate(tmp_path, old, new) == int(addressed)


def test_property_named_defs_is_still_data(tmp_path: Path) -> None:
    """An actual property with the same spelling as a schema keyword remains reachable."""
    old = _doc()
    old["components"]["schemas"]["Item"]["properties"]["$defs"] = _ref("Extra")
    old["components"]["schemas"]["Extra"] = {"type": "string"}
    new = deepcopy(old)
    new["components"]["schemas"]["Extra"]["maxLength"] = 5
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize(
    ("before", "after", "breaking"),
    [
        ({}, {"contains": {"type": "string"}}, True),
        ({}, {"contains": True}, True),
        ({}, {"contains": False}, True),
        ({}, {"contains": {"type": "string"}, "minContains": 0}, False),
        ({"contains": True, "minContains": 0}, {"contains": True}, True),
        ({}, {"prefixItems": [{"type": "string"}]}, True),
        ({}, {"prefixItems": [True, {}]}, False),
        ({"prefixItems": [True]}, {"prefixItems": [True, _ref("Function")]}, True),
        ({"items": False}, {"items": False, "prefixItems": [{"type": "string"}]}, False),
        ({"items": False, "prefixItems": [{"type": "string"}]}, {"items": False}, True),
        ({"prefixItems": [True]}, {"prefixItems": [False]}, True),
        ({}, {"unevaluatedItems": {"type": "integer"}}, True),
    ],
)
def test_array_restrictions_account_for_position_and_default_counts(
    before: Object, after: Object, tmp_path: Path, *, breaking: bool
) -> None:
    """Each positional schema replaces the tail schema at that index. Contains requires one match by default."""
    old, new = _doc(), _doc()
    for doc, rules in ((old, before), (new, after)):
        doc["components"]["schemas"]["Item"]["properties"]["values"] = {"type": "array", **rules}
    assert _diff(old, new).summary["priority_operations"] == ([_WRITE] if breaking else [])
    assert _gate(tmp_path, old, new) == int(breaking)


def test_invalid_nested_pointer_warns_even_with_visited_component(tmp_path: Path) -> None:
    """Reaching an owner via one pointer cannot make a different pointer valid."""
    doc = _doc()
    props = doc["components"]["schemas"]["Item"]["properties"]
    props["bad"] = _ref("Item/properties/missing")
    props["missingIndex"] = _ref("Item/properties/choice/oneOf/2")
    props["choice"] = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
    props["validIndex"] = _ref("Item/properties/choice/oneOf/0")
    props["a/b~c d"] = {"type": "integer"}
    props["validName"] = _ref("Item/properties/a~1b~0c%20d")
    doc["components"]["schemas"]["Unused"] = _ref("Item/properties/choice/oneOf/01")
    warnings = _diff(doc, doc).warnings
    assert len(warnings) == 3
    assert any("Item/properties/missing" in warning for warning in warnings)
    assert any("Item/properties/choice/oneOf/2" in warning for warning in warnings)
    assert any("Item/properties/choice/oneOf/01" in warning for warning in warnings)
    for level in ("review", "breaking"):
        assert _gate(tmp_path, doc, doc, level) == 1


@pytest.mark.parametrize("location", ["inline", "component", "items"])
def test_boolean_request_schema_can_reject_every_input(location: str, tmp_path: Path) -> None:
    """Boolean schemas are contracts, including at the root of a shared component."""
    old, new = _doc(), _doc()
    for doc, allowed in ((old, True), (new, False)):
        schema: object = allowed
        if location == "component":
            doc["components"]["schemas"]["Allowed"] = allowed
            schema = _ref("Allowed")
            doc["paths"]["/pipelines"]["get"] = _get(_ref("Allowed"))
        elif location == "items":
            schema = {"type": "array", "items": allowed}
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json(schema)
    assert _diff(old, new).summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


@pytest.mark.parametrize(
    ("field", "initial", "stricter"),
    [
        ("minimum", -1, 0),
        ("exclusiveMinimum", 1, 1.5),
        ("maximum", 5, 4),
        ("exclusiveMaximum", 0, -1),
        ("minLength", 1, 3),
        ("maxLength", 100, 10),
        ("minItems", 1, 2),
        ("maxItems", 10, 0),
        ("minProperties", 1, 2),
        ("maxProperties", 3, 2),
        ("minContains", 1, 2),
        ("maxContains", 2, 1),
        ("exclusiveMinimum", False, True),
        ("exclusiveMaximum", False, True),
    ],
)
def test_tightened_request_bounds_only_break_writers(field: str, initial: object, stricter: object, tmp_path: Path) -> None:
    """Both the first bound and a more restrictive value can invalidate a request."""
    original, limited, tightened = _doc(), _doc(), _doc()
    for doc, value in ((limited, initial), (tightened, stricter)):
        doc["components"]["schemas"]["Item"]["properties"]["value"] = {field: value}
    original["components"]["schemas"]["Item"]["properties"]["value"] = {}
    for before in (original, limited):
        assert _diff(before, tightened).summary["priority_operations"] == [_WRITE]
        assert _gate(tmp_path, before, tightened) == 1
        assert _gate(tmp_path, tightened, before) == 0


@pytest.mark.parametrize(
    ("before", "after", "breaking"),
    [
        ({"type": "array"}, {"type": "array", "items": {"type": "string"}}, True),
        ({"type": "array"}, {"type": "array", "items": _ref("Function")}, True),
        ({"type": "array"}, {"type": "array", "items": True}, False),
        ({"type": "array"}, {"type": "array", "items": {"description": "any value"}}, False),
        ({"type": "string"}, {"type": "string", "pattern": "^[a-z]+$"}, True),
        ({"type": "string"}, {"type": "string", "pattern": ""}, False),
        ({"type": "string"}, {"type": "string", "pattern": ".*"}, False),
    ],
)
def test_first_item_schema_or_string_pattern_restricts_inputs(
    before: Object, after: Object, tmp_path: Path, *, breaking: bool
) -> None:
    """An unconstrained array or string can acquire its first restriction."""
    old = _doc()
    old["components"]["schemas"]["Item"]["properties"]["value"] = before
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["value"] = after
    assert _diff(old, new).summary["priority_operations"] == ([_WRITE] if breaking else [])
    assert _gate(tmp_path, old, new) == int(breaking)
    assert _gate(tmp_path, new, old) == 0


def test_implicit_bounds_and_unconstrained_branches_do_not_break_requests(tmp_path: Path) -> None:
    """Introducing an existing default or accepting all values adds no restriction."""
    old, new = _doc(), _doc()
    new["components"]["schemas"]["Item"].update(
        {"minLength": 0, "minProperties": 0, "minItems": 0, "minContains": 1, "allOf": [True, {}, {"description": "help"}]}
    )
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize(
    ("kind", "initial", "updated", "reverse_breaks"),
    [
        ("integer", {"exclusiveMaximum": 5}, {"maximum": 4}, False),
        ("integer", {"exclusiveMinimum": -2}, {"minimum": -1}, False),
        ("integer", {"minimum": -1.5}, {"minimum": -1.9}, False),
        ("number", {"exclusiveMaximum": 5}, {"maximum": 5}, True),
        ("number", {"exclusiveMinimum": 2}, {"minimum": 2}, True),
        ("number", {"maximum": 5, "exclusiveMaximum": 4}, {"maximum": 6, "exclusiveMaximum": 4}, False),
    ],
)
def test_effective_numeric_bounds(kind: str, initial: Object, updated: Object, tmp_path: Path, *, reverse_breaks: bool) -> None:
    """Overlapping keywords and discrete integer intervals can express the same limit."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": kind, **initial})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"type": kind, **updated})
    assert _gate(tmp_path, old, new) == 0
    assert _gate(tmp_path, new, old) == int(reverse_breaks)


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("constraint", [{"required": ["id"]}, _ref("Function"), False])
def test_new_request_all_of_conjunct(tmp_path: Path, constraint: object, *, existing: bool) -> None:
    """A new allOf constraint matters even when it is the first branch or a reference."""
    old = _doc()
    if existing:
        old["components"]["schemas"]["Item"]["allOf"] = [_ref("Page")]
    new = deepcopy(old)
    new["components"]["schemas"]["Item"].setdefault("allOf", []).append(constraint)
    assert _diff(old, new).summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


@pytest.mark.parametrize("name", ["description", "enum", "required", "x/a~b"])
def test_dependent_required_uses_literal_names_and_unordered_sets(tmp_path: Path, name: str) -> None:
    """Property dependencies are not documentation or keywords, even inside alternatives."""
    old = _doc()
    old["components"]["schemas"]["Item"]["oneOf"] = [{"dependentRequired": {name: ["a", "b"]}}, {"type": "string"}]
    new = deepcopy(old)
    branches = new["components"]["schemas"]["Item"]["oneOf"]
    dependencies = branches[0]["dependentRequired"][name]
    dependencies.reverse()
    branches.reverse()
    assert _gate(tmp_path, old, new, "review") == 0
    dependencies.append("c")
    report = _diff(old, new)
    [change] = report.components[_SCHEMA + "Item"].changes
    assert "/dependentRequired/" in change.location
    assert change.after == '"c"'
    assert report.summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new, "review") == 1
    # Removing the dependency instead weakens the guarantee for readers.
    assert _diff(new, old).summary["priority_operations"] == [_PIPELINE]


def test_reference_fragment_limits_changes_and_reachable_dependencies(tmp_path: Path) -> None:
    """Neither sibling fields nor their dependencies belong to a property reference."""
    old = _doc()
    old["components"]["schemas"].update(
        {
            "Options": {"properties": {"a/b~c d": {"type": "string"}, "unused": _ref("Other")}},
            "Other": {"type": "integer"},
        }
    )
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Options/properties/a~1b~0c%20d"))
    old["paths"]["/pipelines"]["get"] = _get(_ref("Options"))
    new = deepcopy(old)
    del new["components"]["schemas"]["Options"]["properties"]["unused"]
    new["components"]["schemas"]["Other"]["type"] = "string"
    report = _diff(old, new)
    assert not report.warnings
    assert set(report.operations) == {_PIPELINE}
    assert report.components[_SCHEMA + "Options"].operations == [_PIPELINE]
    assert report.components[_SCHEMA + "Other"].operations == [_PIPELINE]
    for doc in (old, new):
        del doc["paths"]["/pipelines"]["get"]
    assert _gate(tmp_path, old, new, "review") == 0
    new["components"]["schemas"]["Options"]["properties"]["a/b~c d"]["type"] = "integer"
    assert _gate(tmp_path, old, new) == 1


def test_reference_to_a_branch_index_is_positional_even_if_the_union_is_unchanged(tmp_path: Path) -> None:
    """Reordering alternatives only changes the operation that references an array position."""
    old = _doc()
    old["components"]["schemas"]["Options"] = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Options/anyOf/0"))
    old["paths"]["/pipelines"]["get"] = _get(_ref("Options"))
    new = deepcopy(old)
    new["components"]["schemas"]["Options"]["anyOf"].reverse()
    report = _diff(old, new)
    assert set(report.operations) == {_WRITE}
    [change] = report.components[_SCHEMA + "Options"].changes
    assert change.location == "/anyOf/0/type"
    assert _gate(tmp_path, old, new) == 1


def test_fragment_risk_excludes_sibling_breaks_and_follows_recursive_refs(tmp_path: Path) -> None:
    """A changed sibling must not raise a fragment's own risk or pull in other references."""
    old = _doc()
    ref = _ref("Options/oneOf/0")
    old["components"]["schemas"].update(
        {
            "Options": {
                "oneOf": [{"properties": {"mode": {"enum": ["a"]}, "self": ref, "nested": _ref("Nested")}}, {"type": "string"}]
            },
            "Nested": {"type": "integer"},
        }
    )
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(ref)
    new = deepcopy(old)
    options = new["components"]["schemas"]["Options"]["oneOf"]
    options[0]["properties"]["mode"]["enum"].append("b")
    options[1]["type"] = "integer"
    assert _diff(old, new).operations[_WRITE].risk == "review"
    assert _gate(tmp_path, old, new) == 0
    new["components"]["schemas"]["Nested"]["type"] = "string"
    assert _diff(old, new).operations[_WRITE].components[_SCHEMA + "Nested"] == "breaking"
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize("keyword", ["oneOf", "anyOf"])
@pytest.mark.parametrize("tagged", [False, True])
def test_edited_inline_alternatives_match_after_reordering(keyword: str, tmp_path: Path, *, tagged: bool) -> None:
    """Pair different types or same-type tagged objects before comparing expanded enums."""
    old, new = _doc(), _doc()
    for doc, count in ((old, 1), (new, 2)):
        branches = []
        for kind, values in (("string", ["a", "b"]), ("integer", [1, 2])):
            value = {"type": kind, "enum": values[:count]}
            branches.append({"type": "object", "properties": {"kind": {"const": kind}, "value": value}} if tagged else value)
        if doc is new:
            branches.reverse()
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({keyword: branches})
    report = _diff(old, new)
    assert report.operations[_WRITE].risk == "review"
    assert {c.reason for c in report.operations[_WRITE].changes} == {"enum changed"}
    assert _gate(tmp_path, old, new) == 0
    assert _gate(tmp_path, new, old) == 1


@pytest.mark.parametrize(
    ("keyword", "branches", "breaking"),
    [
        ("anyOf", [{"type": "string"}], True),
        ("oneOf", [{"type": "string"}], True),
        ("anyOf", [False, {"type": "integer"}], True),
        ("anyOf", [{}, {"type": "string"}], False),
        ("anyOf", [_ref("Any"), {"type": "integer"}], False),
        ("oneOf", [True], False),
        ("oneOf", [False, {"description": "unconstrained"}], False),
        ("oneOf", [_ref("Any"), _ref("Never")], False),
        ("oneOf", [True, {"type": "string"}], True),
        ("oneOf", [{}, {}], True),
        ("allOf", [_ref("Any"), {"default": 1}], False),
    ],
)
def test_first_alternatives_respect_unconstrained_branches(
    keyword: str, branches: list[object], tmp_path: Path, *, breaking: bool
) -> None:
    """A catch-all satisfies anyOf while oneOf must match exactly once."""
    old = _doc()
    old["components"]["schemas"].update({"Any": True, "Never": False, "Value": {}})
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Value"))
    old["paths"]["/pipelines"]["get"] = _get(_ref("Value"))
    new = deepcopy(old)
    new["components"]["schemas"]["Value"][keyword] = branches
    report = _diff(old, new)
    assert report.summary["priority_operations"] == ([_WRITE] if breaking else [])
    assert report.operations[_PIPELINE].risk == "review"
    assert _gate(tmp_path, old, new) == int(breaking)
    assert _gate(tmp_path, new, old) == 0


@pytest.mark.parametrize("keyword", ["allOf", "anyOf", "oneOf"])
@pytest.mark.parametrize("disabled", [False, _ref("Never")])
def test_disabling_request_branch_breaks_writers(keyword: str, disabled: object, tmp_path: Path) -> None:
    """A branch that previously accepted values can become an always-false schema."""
    old = _doc()
    old["components"]["schemas"]["Never"] = False
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({keyword: [{"type": "string"}]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({keyword: [disabled]})
    assert _diff(old, new).summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


@pytest.mark.parametrize("via_alias", [True, False])
def test_boolean_reference_siblings_and_false_target(tmp_path: Path, *, via_alias: bool) -> None:
    """A true target leaves sibling constraints intact. A false target rejects everything."""
    old = _doc()
    old["components"]["schemas"].update({"Any": True, "Alias": _ref("Any"), "Never": False})
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({})
    new = deepcopy(old)
    schema = {**_ref("Alias" if via_alias else "Any"), "type": "string"}
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json(schema)
    assert any(c.location.endswith("/schema/type") for c in _diff(old, new).operations[_WRITE].changes)
    assert _gate(tmp_path, old, new) == 1
    rejected = deepcopy(old)
    rejected["paths"]["/pipelines"]["post"]["requestBody"] = _json({**_ref("Never"), "description": "never valid"})
    assert _gate(tmp_path, old, rejected) == 1


@pytest.mark.parametrize("owner_edit", [False, True])
def test_report_merges_all_referenced_positions_and_keeps_highest_risk(tmp_path: Path, *, owner_edit: bool) -> None:
    """An expanding enum and a narrowing enum can trade positions in the same union."""
    old = _doc()
    old["components"]["schemas"]["Options"] = {"anyOf": [{"enum": ["a"]}, {"enum": ["a", "b"]}]}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(
        {"properties": {"first": _ref("Options/anyOf/0"), "second": _ref("Options/anyOf/1")}}
    )
    old["paths"]["/pipelines"]["get"] = _get(_ref("Options/anyOf/1"))
    new = deepcopy(old)
    options = new["components"]["schemas"]["Options"]
    options["anyOf"].reverse()
    if owner_edit:
        options["default"] = "a"
    assert _gate(tmp_path, old, new) == 1
    md = (tmp_path / "report.md").read_text()
    report = json.loads((tmp_path / "report.json").read_bytes())["reports"][0]
    component = report["components"][_SCHEMA + "Options"]
    assert component["risk"] == "breaking"
    assert report["operations"][_PIPELINE]["risk"] == "review"
    assert report["operations"][_WRITE]["risk"] == "breaking"
    expected = {"/anyOf/0/enum": "review", "/anyOf/1/enum": "breaking"}
    if owner_edit:
        expected["/default"] = "review"
    assert len(component["changes"]) == len(expected)
    assert {c["location"]: c["risk"] for c in component["changes"]} == expected
    for location in expected:
        assert md.count(f"`{location}`") == 1


@pytest.mark.parametrize("initial", [{}, {"uniqueItems": False}])
def test_only_enforcing_unique_request_items_breaks_writers(initial: Object, tmp_path: Path) -> None:
    """Removing a uniqueness constraint expands the set of accepted inputs."""
    old = _doc()
    old["components"]["schemas"]["Item"]["properties"]["values"] = {"type": "array", **initial}
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["values"]["uniqueItems"] = True
    report = _diff(old, new)
    assert report.summary["priority_operations"] == [_WRITE]
    assert report.operations[_PIPELINE].risk == "review"
    assert _gate(tmp_path, old, new) == 1
    assert _gate(tmp_path, new, old) == 0


def _tagged(tag: str) -> Object:
    return {"type": "object", "required": ["kind"], "properties": {"kind": {"const": tag}}}


@pytest.mark.parametrize(
    ("original", "extra", "overlap"),
    [
        ([{"type": "string"}, {"type": "integer"}], {"enum": ["a"]}, True),
        ([{"type": "string"}], {"type": "integer"}, False),
        ([{"type": "number"}], {"type": "integer"}, True),
        ([{"type": ["string", "null"]}], {"const": None}, True),
        ([{"enum": ["a", "b"]}], {"const": "c"}, False),
        ([{"enum": ["a", "b"]}], {"const": "a"}, True),
        ([{"type": "string"}], False, False),
        ([{"type": "integer"}], {"enum": [False]}, False),
        ([{"type": "integer"}], {"enum": [1.0]}, True),
        ([_tagged("csv")], _tagged("json"), False),
        ([_tagged("csv")], _tagged("csv"), True),
        ([{"type": "object"}], {"type": "object", "required": ["id"]}, True),
        ([_ref("Text")], _ref("Choice"), True),
        ([_ref("Function")], _ref("Choice"), False),
    ],
)
def test_new_one_of_branch_can_invalidate_existing_inputs(
    original: list[object], extra: object, tmp_path: Path, *, overlap: bool
) -> None:
    """Unions require distinct matches only for oneOf, and only requests should block writers."""
    old = _doc()
    schemas = old["components"]["schemas"]
    schemas.update({"Text": {"type": "string"}, "Choice": {"enum": ["x"]}})
    schemas["Item"]["properties"]["value"] = {"oneOf": original}
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["value"]["oneOf"].append(extra)
    assert _diff(old, new).summary["priority_operations"] == ([_WRITE] if overlap else [])
    assert _gate(tmp_path, old, new) == int(overlap)
    for doc in (old, new):
        value = doc["components"]["schemas"]["Item"]["properties"]["value"]
        value["anyOf"] = value.pop("oneOf")
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize("disabled", [False, _ref("Never")])
def test_one_of_disabled_branch_only_matters_when_enabled(disabled: object, tmp_path: Path) -> None:
    """Enabling a branch can introduce overlap, while dropping a disabled alternative cannot."""
    old = _doc()
    old["components"]["schemas"]["Never"] = False
    old["components"]["schemas"]["Text"] = {"type": "string"}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Text"), disabled]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Text")]})
    assert _gate(tmp_path, old, new) == 0
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Text"), {"const": "a"}]})
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize(
    ("original", "wider", "other", "overlap"),
    [
        ({"enum": ["a"]}, {"enum": ["a", "b"]}, {"enum": ["b"]}, True),
        ({"enum": ["a", "b"]}, {"enum": ["a", "b", "c"]}, {"enum": ["b", "c"]}, True),
        ({"enum": ["a"]}, {"enum": ["a", "c"]}, {"enum": ["b"]}, False),
        ({"type": "string", "enum": ["a"]}, {"type": "string"}, {"const": "b"}, True),
        ({"type": "string", "enum": ["a"]}, {"type": "string"}, {"type": "string"}, True),
        ({"type": "string", "enum": ["a"]}, {"type": "string"}, {"const": "a"}, False),
        ({"type": "number", "maximum": 5}, {"type": "number", "maximum": 6}, {"type": "integer", "minimum": 6}, True),
        (
            {"type": "integer", "minimum": 0},
            {"type": "integer", "minimum": -1},
            {"type": "integer", "exclusiveMinimum": -1},
            False,
        ),
        ({"type": "number", "maximum": 5}, {"type": "number", "maximum": 6}, {"type": "number", "minimum": 4}, True),
        ({"type": "number", "maximum": 5}, {"type": "number", "maximum": 6}, {"type": "number", "maximum": 4}, False),
        ({"type": "number", "exclusiveMaximum": 5}, {"type": "number", "maximum": 5}, {"type": "number", "minimum": 5}, True),
        ({"type": "string", "maxLength": 5}, {"type": "string", "maxLength": 6}, {"type": "string", "minLength": 9}, False),
        ({"type": "array", "maxItems": 1}, {"type": "array", "maxItems": 2}, {"type": "array", "minItems": 2}, True),
        ({"type": "string"}, True, {"type": "integer"}, True),
    ],
)
@pytest.mark.parametrize("referenced", [False, True])
def test_widening_exclusive_alternative_can_break_requests(
    original: object, wider: object, other: Object, tmp_path: Path, *, referenced: bool, overlap: bool
) -> None:
    """Expanding a retained branch can cause values from a different branch to match twice."""
    old, new = _doc(), _doc()
    for doc, branch in ((old, original), (new, wider)):
        if referenced:
            doc["components"]["schemas"].update({"Choice": branch, "Other": other})
        options = [_ref("Choice"), _ref("Other")] if referenced else [branch, other]
        doc["components"]["schemas"]["Item"]["properties"]["value"] = {"oneOf": options}
    report = _diff(old, new)
    assert report.summary["priority_operations"] == ([_WRITE] if overlap else [])
    assert _gate(tmp_path, old, new) == int(overlap)
    for doc in (old, new):
        value = doc["components"]["schemas"]["Item"]["properties"]["value"]
        value["anyOf"] = value.pop("oneOf")
    assert _gate(tmp_path, old, new) == 0


def test_one_of_overlap_through_referenced_connector_tag(tmp_path: Path) -> None:
    """The branch list and each reference can remain unchanged when a connector tag expands."""
    old = _doc()
    schemas = old["components"]["schemas"]
    schemas["FirstKind"] = {"enum": ["kafka"]}
    schemas["First"] = _tagged("kafka")
    schemas["First"]["properties"]["kind"] = _ref("FirstKind")
    schemas["Second"] = _tagged("msk")
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("First"), _ref("Second")]})
    new = deepcopy(old)
    new["components"]["schemas"]["FirstKind"]["enum"].append("msk")
    assert _gate(tmp_path, old, new) == 1
    new["components"]["schemas"]["FirstKind"]["enum"] = ["kafka", "other"]
    assert _gate(tmp_path, old, new) == 0


def test_new_only_overlap_cannot_reject_an_existing_input(tmp_path: Path) -> None:
    """Two enum branches that both expand to a new value retain every old value."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [{"enum": ["a"]}, {"enum": ["b"]}]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [{"enum": ["a", "c"]}, {"enum": ["b", "c"]}]})
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize(
    ("wider", "other", "breaking"),
    [
        ({"enum": ["none", "enabled"]}, {"enum": ["enabled"]}, True),
        ({"enum": ["none", "other"]}, {"enum": ["enabled"]}, False),
        ({"enum": ["none", "other"]}, {"enum": ["none", "other"]}, True),
        ({"type": "string"}, {"type": "integer"}, False),
        ({"type": "string"}, {"enum": ["enabled"]}, True),
        ({"enum": ["none", "enabled"]}, False, False),
    ],
)
@pytest.mark.parametrize("referenced", [False, True])
def test_widening_optional_property_can_create_exclusive_overlap(
    wider: Object, other: object, tmp_path: Path, *, breaking: bool, referenced: bool
) -> None:
    """The two branches also need to remain exclusive when a caller supplies the optional protocol."""
    old, new = _doc(), _doc()
    for doc, rule in ((old, {"type": "string", "enum": ["none"]}), (new, {"type": "string", **wider})):
        schemas = doc["components"]["schemas"]
        if referenced:
            schemas["Protocol"] = rule
        first = {"type": "object", "properties": {"protocol": _ref("Protocol") if referenced else rule}}
        second = {"type": "object", "properties": {"protocol": other}}
        schemas["Item"]["properties"]["value"] = {"oneOf": [first, second]}
    assert _diff(old, new).summary["priority_operations"] == ([_WRITE] if breaking else [])
    assert _gate(tmp_path, old, new) == int(breaking)
    for doc in (old, new):
        schema = doc["components"]["schemas"]["Item"]["properties"]["value"]
        schema["anyOf"] = schema.pop("oneOf")
    assert _gate(tmp_path, old, new) == 0


def test_optional_property_cannot_overlap_if_peer_rejects_unknown_fields(tmp_path: Path) -> None:
    """When an omitted field is forbidden by the peer, its newly accepted values cannot match twice."""
    old, new = _doc(), _doc()
    for doc, protocols in ((old, ["none"]), (new, ["none", "enabled"])):
        first = {"type": "object", "properties": {"protocol": {"enum": protocols}}}
        second = {"type": "object", "additionalProperties": False}
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [first, second]})
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize(("choice", "breaking"), [("enabled", True), ("other", False)])
def test_exclusive_overlap_can_involve_unnamed_properties(choice: str, tmp_path: Path, *, breaking: bool) -> None:
    """A map entry can start matching both alternatives even when its name isn't in properties."""
    old, new = _doc(), _doc()
    for doc, protocols in ((old, ["none"]), (new, ["none", choice])):
        first = {"type": "object", "additionalProperties": {"enum": protocols}}
        second = {"type": "object", "additionalProperties": {"enum": ["enabled"]}}
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [first, second]})
    assert _gate(tmp_path, old, new) == int(breaking)


def test_releasing_required_key_can_overlap_when_protocol_is_optional(tmp_path: Path) -> None:
    """Cribl's SNMP branches allow an omitted protocol, so their enum tags alone cannot separate them."""
    old = _doc()
    plain = {"type": "object", "properties": {"protocol": {"enum": ["none"]}}}
    secured = {"type": "object", "properties": {"protocol": {"enum": ["enabled"]}}, "required": ["key"]}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [plain, secured]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [plain, {**secured, "required": []}]})
    assert _gate(tmp_path, old, new) == 1
    for doc in (old, new):
        choices = doc["paths"]["/pipelines"]["post"]["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
        choices[0]["required"] = ["protocol"]
    assert _gate(tmp_path, old, new) == 0


@pytest.mark.parametrize(
    ("choice", "peer", "breaking"),
    [("b", "b", True), ("c", "b", False), ("b", "c", False)],
)
@pytest.mark.parametrize("placement", ["branch", "property", "referenced"])
def test_one_of_overlap_after_widening_all_of(
    choice: str, peer: str, placement: str, tmp_path: Path, *, breaking: bool
) -> None:
    """An alternative must satisfy every conjunct, including a referenced enum and a fixed outer limit."""
    old, new = _doc(), _doc()
    for doc, values in ((old, ["a"]), (new, ["a", choice])):
        schemas = doc["components"]["schemas"]
        rule = {"enum": values}
        if placement == "referenced":
            schemas["Conjunct"] = rule
            rule = _ref("Conjunct")
        first = {"allOf": [{"type": "string", "enum": ["a", "b"]}, {"allOf": [rule]}]}
        other = {"const": peer}
        if placement == "property":
            first = {"type": "object", "properties": {"kind": first}}
            other = {"type": "object", "properties": {"kind": other}}
        schemas["Item"]["properties"]["choice"] = {"oneOf": [first, other]}
    assert _diff(old, new).summary["priority_operations"] == ([_WRITE] if breaking else [])
    assert _gate(tmp_path, old, new) == int(breaking)


@pytest.mark.parametrize(("maximum", "breaking"), [(4, False), (6, True)])
def test_shared_recursive_all_of_keeps_tightest_numeric_bound(maximum: int, tmp_path: Path, *, breaking: bool) -> None:
    """A repeated or cyclic edge must not hide the strongest inherited restriction or loop forever."""
    old, new = _doc(), _doc()
    for doc, limit in ((old, 3), (new, 7)):
        schemas = doc["components"]["schemas"]
        schemas["Base"] = {"type": "integer", "maximum": maximum, "allOf": [_ref("Base")]}
        schemas["Part"] = {"allOf": [_ref("Base"), {"maximum": limit}, _ref("Base")]}
        doc["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Part"), {"type": "integer", "minimum": 5}]})
    assert _gate(tmp_path, old, new) == int(breaking)


def test_existing_request_pattern_change_requires_review_before_reuse(tmp_path: Path) -> None:
    """A changed expression can narrow an existing input, without executing the expression."""
    old = _doc()
    old["components"]["schemas"]["Item"]["properties"]["id"] = {"type": "string", "pattern": "^[a-z]+$"}
    new = deepcopy(old)
    new["components"]["schemas"]["Item"]["properties"]["id"]["pattern"] = "^[a-z]{2,4}$"
    assert _diff(old, new).summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, old, new) == 1
    new["components"]["schemas"]["Item"]["properties"]["id"]["pattern"] = ".*"
    assert _gate(tmp_path, old, new) == 0


def test_one_of_replacement_cannot_overlap_removed_alternative() -> None:
    """Only retained branches can cause ambiguous matches after an alternative is renamed."""
    old = _doc()
    old["components"]["schemas"].update({"Text": {"type": "string"}, "TextUpdate": {"type": "string"}})
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Text"), _ref("Item")]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("TextUpdate"), _ref("Item")]})
    changes = _diff(old, new).operations[_WRITE].changes
    assert {change.reason for change in changes} == {"accepted schema branch removed", "oneOf branch changed"}


@pytest.mark.parametrize(("added_type", "breaking"), [("new_connector", False), ("kafka", True)])
def test_connector_one_of_distinguishes_referenced_type_tags(added_type: str, tmp_path: Path, *, breaking: bool) -> None:
    """Cribl defines some required connector tags through separate TypeOptions components."""
    old = _doc()
    schemas = old["components"]["schemas"]
    schemas["TypeOptions"] = {"type": "string", "enum": ["kafka"]}
    schemas["Kafka"] = {
        "type": "object",
        "required": ["type"],
        "properties": {"type": {**_ref("TypeOptions"), "description": "Connector type identifier."}},
    }
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Kafka")]})
    new = deepcopy(old)
    new["components"]["schemas"]["AddedType"] = {"enum": [added_type]}
    new["components"]["schemas"]["Added"] = {
        "type": "object",
        "required": ["type"],
        "properties": {"type": _ref("AddedType")},
    }
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"oneOf": [_ref("Kafka"), _ref("Added")]})
    assert _gate(tmp_path, old, new) == int(breaking)


@pytest.mark.parametrize(
    ("target", "sibling", "breaking"),
    [
        (["a"], ["a", "b"], True),
        (["a", "b"], ["b"], True),
        (["a"], ["b"], True),
        (["a", "b", "c"], ["a", "b"], False),
        (["a", "b"], ["a", "b", "c"], False),
    ],
)
def test_schema_reference_and_sibling_enums_both_limit_inputs(
    target: list[str], sibling: list[str], tmp_path: Path, *, breaking: bool
) -> None:
    """An alias cannot override the referenced enum, regardless of which side narrows it."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": ["a", "b"]})
    new = deepcopy(old)
    new["components"]["schemas"].update({"Mode": {"enum": target}, "Alias": {**_ref("Mode"), "enum": sibling}})
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Alias"))
    assert _gate(tmp_path, old, new) == int(breaking)


def test_schema_reference_siblings_preserve_nested_constraints(tmp_path: Path) -> None:
    """Colliding object keywords must keep restrictions from both schema locations."""
    old = _doc()
    original = {"properties": {"name": {"maxLength": 50}}}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(original)
    new = deepcopy(old)
    new["components"]["schemas"]["Options"] = {"properties": {"name": {"maxLength": 10}}}
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({**_ref("Options"), **original})
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize(
    ("declaration", "limit"),
    [
        ({"properties": {"name": {"type": "string"}}}, {"additionalProperties": False}),
        ({"patternProperties": {"^id": {"type": "integer"}}}, {"additionalProperties": False}),
        ({"prefixItems": [{"type": "string"}]}, {"items": False}),
        ({"contains": {"type": "string"}}, {"minContains": 0}),
    ],
)
@pytest.mark.parametrize("reverse", [True, False])
def test_schema_reference_keeps_local_keyword_scope(
    declaration: Object, limit: Object, tmp_path: Path, *, reverse: bool
) -> None:
    """Moving one of two interacting keywords across a reference can invalidate old inputs."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({**declaration, **limit})
    new = deepcopy(old)
    target, sibling = (limit, declaration) if reverse else (declaration, limit)
    new["components"]["schemas"]["Options"] = target
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({**_ref("Options"), **sibling})
    assert _gate(tmp_path, old, new) == 1


@pytest.mark.parametrize(
    ("declaration", "limit"),
    [
        ({"properties": {"name": {"type": "string"}}}, {"unevaluatedProperties": False}),
        ({"prefixItems": [{"type": "string"}]}, {"unevaluatedItems": False}),
    ],
)
def test_unevaluated_rules_can_see_annotations_inside_references_only(
    declaration: Object, limit: Object, tmp_path: Path
) -> None:
    """Outer limits see the referenced fields, but referenced limits cannot see outer fields."""
    old = _doc()
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({**declaration, **limit})
    for target, sibling, expected in ((declaration, limit, 0), (limit, declaration, 1)):
        new = deepcopy(old)
        new["components"]["schemas"]["Options"] = target
        new["paths"]["/pipelines"]["post"]["requestBody"] = _json({**_ref("Options"), **sibling})
        assert _gate(tmp_path, old, new) == expected


@pytest.mark.parametrize(("target", "sibling", "expected"), [(["a"], ["a", "b"], 1), (["a", "b"], ["a"], 0)])
def test_openapi_30_schema_reference_ignores_sibling_enum(
    target: list[str], sibling: list[str], expected: int, tmp_path: Path
) -> None:
    """Only the referenced schema determines which enum values a 3.0 request accepts."""
    old = _doc()
    old["openapi"] = "3.0.3"
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": ["a", "b"]})
    new = deepcopy(old)
    new["components"]["schemas"].update({"Mode": {"enum": target}, "default": {**_ref("Mode"), "enum": sibling}})
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("default"))
    assert _gate(tmp_path, old, new) == expected


def test_ignored_30_siblings_do_not_create_dependencies_or_hide_31_tightening(tmp_path: Path) -> None:
    """Normalize each snapshot before indexing, including references with unchanged names."""
    old = _doc()
    old["openapi"] = "3.0.3"
    old["components"]["schemas"]["Mode"] = {"enum": ["a", "b"]}
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json(_ref("Mode"))
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json(
        {**_ref("Mode"), "enum": ["a"], "properties": {"ignored": _ref("Missing")}}
    )
    assert not _diff(old, new).operations
    assert _gate(tmp_path, old, new, "review") == 0
    del new["paths"]["/pipelines"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
    upgraded = deepcopy(new)
    upgraded["openapi"] = "3.1.0"
    report = _diff(new, upgraded)
    assert len(report.warnings) == 1
    assert "dialect changed" in report.warnings[0]
    assert report.summary["priority_operations"] == [_WRITE]
    assert _gate(tmp_path, new, upgraded) == 1


def test_openapi_30_reference_normalization_preserves_enum_data(tmp_path: Path) -> None:
    """A literal enum object with a $ref key is payload data, including its other fields."""
    old = _doc()
    old["openapi"] = "3.0.3"
    old["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": [{**_ref("Mode"), "data": 1}]})
    new = deepcopy(old)
    new["paths"]["/pipelines"]["post"]["requestBody"] = _json({"enum": [{**_ref("Mode"), "data": 2}]})
    assert not _diff(old, new).warnings
    assert _gate(tmp_path, old, new) == 1


def test_non_schema_reference_siblings_retain_reference_behavior(tmp_path: Path) -> None:
    """A shared response with its own description should remain equivalent to the inline response."""
    old = _doc()
    new = deepcopy(old)
    response = new["paths"]["/pipelines"]["get"]["responses"]["200"]
    new["components"]["responses"] = {"Page": {**response, "description": "Shared"}}
    new["paths"]["/pipelines"]["get"]["responses"]["200"] = {"$ref": "#/components/responses/Page", "description": "Success"}
    assert _gate(tmp_path, old, new) == 0
    assert not any(c.location.endswith("/allOf") for c in _diff(old, new).operations[_PIPELINE].changes)


def _commit(repo: Path, message: str) -> str:
    git(repo, "add", "--", "specs")
    git(
        repo,
        "-c",
        "user.name=Spec Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "-q",
        "-m",
        message,
    )
    return revision(repo, "HEAD")


def _repository(tmp_path: Path) -> Path:
    repo = tmp_path / "local spec clone"
    (repo / "specs").mkdir(parents=True)
    git(repo, "init", "--quiet")
    return repo


def test_git_defaults_history_explicit_range_and_multiple_specs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Select previous commits independently and never read or alter dirty checkout data."""
    repo = _repository(tmp_path)
    one = repo / "specs/control-plane.yml"
    two = repo / "specs/control-plane-v2-full.yml"
    doc = _doc()
    one.write_bytes(_snapshot(doc).data)
    two.write_bytes(_snapshot(doc).data)
    first = _commit(repo, "start")
    del doc["paths"]["/health"]
    one.write_bytes(_snapshot(doc).data)
    second = _commit(repo, "first release")
    two.write_bytes(_snapshot(doc).data)
    third = _commit(repo, "another channel")
    one.write_text("dirty", encoding="utf-8")

    args = ["--repo", str(repo)]
    assert main([*args, "--history", "2"]) == 0
    log = capsys.readouterr().out
    assert first in log
    assert second in log
    assert "4.test" in log
    assert third not in log
    out = tmp_path / "new dir/out.json"
    md = tmp_path / "out.md"
    opts = [*args, "--json", str(out), "--markdown", str(md)]
    assert main([*opts, "--spec", "control-plane", "--spec", "specs/control-plane-v2-full.yml", "--fail-on", "breaking"]) == 1
    reports = json.loads(out.read_text(encoding="utf-8"))["reports"]
    assert len(reports) == 2
    for r in reports:
        assert r["before"]["commit"] == first
        assert r["after"]["commit"] == third
        assert r["operations"]["GET /health"]["status"] == "removed"
        assert r["warnings"] == []
    assert "GET /health" in md.read_text(encoding="utf-8")
    assert main([*opts, "--base", "HEAD~1", "--head", third]) == 0
    scoped = json.loads(out.read_text(encoding="utf-8"))["reports"][0]
    assert scoped["before"]["commit"] == second
    assert not scoped["operations"]
    assert one.read_text(encoding="utf-8") == "dirty"
    assert revision(repo, "HEAD") == third


def test_local_files_cli_yaml_json_and_display_limits(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Compare snapshots offline with numeric status keys and preserve machine-readable detail."""
    old = tmp_path / "first.yml"
    new = tmp_path / "second.json"
    out = tmp_path / "report.json"
    old.write_text(
        "openapi: 3.0.3\ninfo: {version: '1'}\npaths:\n  /health:\n    get:\n      responses:\n"
        "        200: {description: OK}\n  /pipelines:\n    get:\n      responses:\n        '200': {description: OK}\n",
        encoding="utf-8",
    )
    new.write_text('{"openapi":"3.0.3","info":{"version":"2"},"paths":{}}', encoding="utf-8")
    args = ["--files", str(old), str(new), "--json", str(out), "--limit", "1"]
    assert main(args) == 0
    assert "1 more" in capsys.readouterr().out
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1
    report = payload["reports"][0]
    assert len(report["operations"]) == 2
    assert report["before"]["sha256"] != report["after"]["sha256"]
    assert report["after"]["commit"] is None
    original = out.read_bytes()
    assert main(args) == 0
    assert original == out.read_bytes()


def test_resume_report_uses_every_reviewed_commit_even_when_versions_repeat(tmp_path: Path) -> None:
    """A later run includes skipped revisions and uses all previously reviewed channels."""
    repo = _repository(tmp_path)
    first = repo / "specs/control-plane.yml"
    other = repo / "specs/control-plane-v2-full.yml"
    doc = _doc()
    first.write_bytes(_snapshot(doc).data)
    other.write_bytes(_snapshot(doc).data)
    base = _commit(repo, "baseline")
    reviewed = tmp_path / "reviewed.json"
    out = tmp_path / "new.json"
    args = ["--repo", str(repo), "--markdown", str(tmp_path / "report.md")]
    assert (
        main([*args, "--base", base, "--spec", "control-plane", "--spec", "control-plane-v2-full", "--json", str(reviewed)])
        == 0
    )
    original = reviewed.read_bytes()
    del doc["paths"]["/health"]
    first.write_bytes(_snapshot(doc).data)
    _commit(repo, "removed health")
    del doc["paths"]["/pipelines"]["post"]
    first.write_bytes(_snapshot(doc).data)
    head = _commit(repo, "removed writes")
    followup = [*args, "--since-report", str(reviewed)]
    assert main([*followup, "--json", str(out), "--fail-on", "breaking"]) == 1
    one, two = json.loads(out.read_bytes())["reports"]
    assert one["before"]["commit"] == two["before"]["commit"] == base
    assert one["after"]["commit"] == two["after"]["commit"] == head
    assert one["before"]["version"] == one["after"]["version"]
    assert set(one["operations"]) == {"GET /health", _WRITE}
    assert not two["operations"]
    for extra in (["--json", str(reviewed)], ["--spec", "mgmt-plane"], ["--base", head]):
        with pytest.raises(SystemExit) as exc:
            main([*followup, *extra])
        assert exc.value.code == 2
    assert reviewed.read_bytes() == original


@pytest.mark.parametrize("value", [{}, {"schema_version": 1, "reports": [{"after": {"file": "old.json", "commit": None}}]}])
def test_reject_invalid_baseline(value: Object, tmp_path: Path) -> None:
    """Never silently fall back to HEAD when the reviewed baseline is unavailable."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        main(["--since-report", str(path)])
    assert error.value.code == 2


def test_review_gate_separates_unknown_breakage_and_mapped_deprecations(tmp_path: Path) -> None:
    """The optional check should trigger only at the requested mapped risk level."""
    old = _doc()
    old["paths"]["/unknown"] = {"get": _get({})}
    new = deepcopy(old)
    del new["paths"]["/unknown"]
    before, after = tmp_path / "old.json", tmp_path / "new.json"
    before.write_bytes(_snapshot(old).data)
    after.write_bytes(_snapshot(new).data)
    args = ["--files", str(before), str(after), "--fail-on"]
    assert main([*args, "review"]) == 0
    new["paths"]["/pipelines"]["get"]["deprecated"] = True
    after.write_bytes(_snapshot(new).data)
    assert "### Newly deprecated\n\n- `GET /pipelines`\n" in markdown([_diff(old, new)], 1)
    assert main([*args, "breaking"]) == 0
    assert main([*args, "review"]) == 1


def test_history_hints_use_top_level_info_and_skip_schema_version_fields() -> None:
    """The production and full specs use different indentation and info placement."""
    data = b'openapi: 3.1.0\npaths: {}\ninfo:\n    description: |\n        Some text\n\n    version: "4.21"\ncomponents: {}'
    assert Snapshot("v2.yml", data).version_hint() == "4.21"
    assert Snapshot("other.yml", b"other:\n  version: 1").version_hint() == "unknown"


def test_ref_warnings_and_review_exit(tmp_path: Path) -> None:
    """Missing and external targets stay visible, including in otherwise identical specs."""
    doc = _doc()
    doc["paths"]["/health"] = {"get": _get({"$ref": "https://example.invalid/common.yml#/Type"})}
    del doc["components"]["schemas"]["Function"]
    file = tmp_path / "invalid.json"
    file.write_bytes(_snapshot(doc).data)
    report = _diff(doc, doc)
    assert len(report.warnings) == 2
    assert "Unresolved" in markdown([report], 0)
    assert main(["--files", str(file), str(file), "--fail-on", "review"]) == 1


@pytest.mark.parametrize(
    "extra",
    [["--spec", "../bad"], ["--head", "--all"], ["--history", "0"], ["--base", "nonexistent"], ["--spec", "missing.yml"], []],
)
def test_invalid_revision_and_missing_baseline_fail_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    """Never substitute an empty document for an unavailable revision."""
    repo = _repository(tmp_path)
    (repo / "specs/control-plane.yml").write_bytes(_snapshot(_doc()).data)
    _commit(repo, "only one")
    with pytest.raises(SystemExit) as exc:
        main(["--repo", str(repo), *extra])
    assert exc.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        b"openapi: 3.1.0\npaths: {}\npaths: {}",
        b'{"openapi":"3.1.0","paths":{},"paths":{}}',
        b"openapi: 3.1.0\npaths: !!python/object/apply:builtins.str [x]",
        b"paths: {}",
        b"openapi: 3.1.0\npaths: []",
        b"invalid yaml: [",
    ],
)
def test_duplicate_keys_unsafe_tags_and_bad_schemas(content: bytes) -> None:
    """Malformed documents are not usable baselines."""
    with pytest.raises(ValueError, match=r"test\.yml"):
        Snapshot("test.yml", content).parse()


def test_yaml_fields_and_native_null() -> None:
    """OpenAPI field names such as 'on' and '=' must survive loading."""
    snap = Snapshot("test.yml", b"openapi: 3.1.0\npaths: {}\ninfo: {on: false, off: true, sample: =, other: null}")
    assert snap.parse()["info"] == {"on": False, "off": True, "sample": "=", "other": None}


def test_output_conflicts_and_errors_do_not_overwrite_input(tmp_path: Path) -> None:
    """Reject input/output collisions before writing any file."""
    file = tmp_path / "spec.yml"
    file.write_bytes(_snapshot(_doc()).data)
    args = ["--files", str(file), str(file)]
    out = tmp_path / "report.out"
    for extra in (
        ["--markdown", str(file)],
        ["--json", str(out), "--markdown", str(out)],
        ["--base", "HEAD"],
        ["--limit", "-1"],
    ):
        with pytest.raises(SystemExit) as exc:
            main([*args, *extra])
        assert exc.value.code == 2
    assert file.read_bytes() == _snapshot(_doc()).data
    assert not out.exists()
