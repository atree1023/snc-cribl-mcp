"""Conservative JSON Schema checks for reference siblings and exclusive alternatives."""

from collections.abc import Callable

from .inputs import Object

type Resolve = Callable[[object], object]

_JSON_TYPES: dict[type, str] = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    list: "array",
    dict: "object",
    type(None): "null",
}
_TYPES = frozenset(_JSON_TYPES.values())
_ANNOTATIONS = frozenset(
    {
        "$comment",
        "$id",
        "$schema",
        "default",
        "deprecated",
        "description",
        "example",
        "examples",
        "externalDocs",
        "readOnly",
        "summary",
        "title",
        "writeOnly",
        "xml",
    }
)


def _kind(value: object) -> str:
    if isinstance(value, float) and value.is_integer():
        return "integer"
    return _JSON_TYPES[type(value)]


def _same_value(left: object, right: object) -> bool:
    """JSON distinguishes booleans from numbers, but equates 1 and 1.0."""
    if _kind(left) != _kind(right):
        return False
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(_same_value, left, right, strict=True))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_same_value(left[key], right[key]) for key in left)
    return left == right


def conjoin(target: Object, siblings: Object) -> object:
    """Keep both schemas. Collapse common intersections to avoid reporting equivalent moves."""
    result = {**target, **siblings}
    for key in sorted((target.keys() & siblings.keys()) - _ANNOTATIONS):
        left, right = target[key], siblings[key]
        if key.startswith("x-") or _same_value(left, right):
            continue
        if key == "enum":
            result[key] = [v for v in left if any(_same_value(v, other) for other in right)]
            if not result[key]:
                return False
        elif key == "required":
            result[key] = sorted(set(left) | set(right))
        elif key == "uniqueItems":
            result[key] = left or right
        else:
            # Overwriting a repeated keyword can silently discard a constraint.
            return {"allOf": [target, siblings]}
    return result


def _literals(schema: Object) -> list[object] | None:
    if "const" in schema:
        return [schema["const"]]
    values = schema.get("enum")
    return list(values) if isinstance(values, list) else None


def _types(schema: Object) -> set[str]:
    kind = schema.get("type", _TYPES)
    allowed: set[str] = {kind} if isinstance(kind, str) else set(kind)
    if "number" in allowed:
        allowed.add("integer")
    if schema.get("nullable"):
        allowed.add("null")
    values = _literals(schema)
    if values is not None:
        allowed.intersection_update(_kind(value) for value in values)
    return allowed


def _disjoint_values(left: Object, right: Object) -> bool:
    if _types(left).isdisjoint(_types(right)):
        return True
    first, second = _literals(left), _literals(right)
    return first is not None and second is not None and not any(_same_value(a, b) for a in first for b in second)


def may_overlap(left: object, right: object, resolve_left: Resolve, resolve_right: Resolve) -> bool:
    """Only exempt oneOf additions when the value types, literals or required tags prove disjointness."""
    if left is False or right is False:
        return False
    if not isinstance(left, dict) or not isinstance(right, dict):
        return True
    if _disjoint_values(left, right):
        return False
    if _types(left) & _types(right) == {"object"}:
        required = set(left.get("required", [])) | set(right.get("required", []))
        for name in required:
            # Connector tags can themselves be references, such as Cribl's TypeOptions.
            a = resolve_left(left.get("properties", {}).get(name))
            b = resolve_right(right.get("properties", {}).get(name))
            if isinstance(a, dict) and isinstance(b, dict) and _disjoint_values(a, b):
                return False
    return True
