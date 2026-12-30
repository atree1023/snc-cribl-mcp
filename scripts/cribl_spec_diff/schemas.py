"""Conservative JSON Schema checks for reference siblings and exclusive alternatives."""

from collections.abc import Callable, Iterable, Iterator
from math import ceil, floor, inf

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
# These keywords use adjacent keywords in their own schema object only.
_ADJACENT = {
    "additionalProperties": {"properties", "patternProperties"},
    "items": {"prefixItems"},
    "contains": {"minContains", "maxContains"},
    "if": {"then", "else"},
}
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


def normalize_types(schema: Object) -> Object:
    """Compare singleton and union spellings of a schema type without rewriting literal values."""
    raw = schema.get("type")
    if not isinstance(raw, list) or not raw or not all(isinstance(t, str) and t in _TYPES for t in raw):
        return schema
    kinds = set(raw)
    if "number" in kinds:
        kinds.discard("integer")
    ordered = sorted(kinds)
    return {**schema, "type": ordered[0] if len(ordered) == 1 else ordered}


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


def _separate_scopes(target: Object, siblings: Object) -> bool:
    # An unevaluated* rule inside the target cannot see annotations outside it.
    if {"unevaluatedItems", "unevaluatedProperties"} & target.keys() and siblings.keys() - _ANNOTATIONS:
        return True
    return any(
        key in schema and neighbors.intersection(other.keys() - schema.keys())
        for schema, other in ((target, siblings), (siblings, target))
        for key, neighbors in _ADJACENT.items()
    )


def _with_target(target: Object, siblings: Object) -> Object:
    """Keep the target nested so only the outer schema sees both sets of annotations."""
    return {**siblings, "allOf": [target, *siblings.get("allOf", [])]}


def conjoin(target: Object, siblings: Object) -> object:
    """Keep both schemas. Collapse common intersections to avoid reporting equivalent moves."""
    target, siblings = normalize_types(target), normalize_types(siblings)
    if _separate_scopes(target, siblings):
        return _with_target(target, siblings)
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
            return _with_target(target, siblings)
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


NUMERIC_BOUNDS = frozenset({"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"})
_SIZE = {"string": ("minLength", "maxLength"), "array": ("minItems", "maxItems"), "object": ("minProperties", "maxProperties")}
_DOMAIN = frozenset(
    {
        "type",
        "nullable",
        "const",
        "enum",
        *NUMERIC_BOUNDS,
        *(key for bounds in _SIZE.values() for key in bounds),
    }
)


type Endpoint = tuple[float, int]


def _numeric_bound(schema: Object, *, lower: bool, integer: bool) -> Endpoint:
    """At the same value, an open upper end precedes an inclusive end, then an open lower end."""
    key, default, sign = ("minimum", -inf, 1) if lower else ("maximum", inf, -1)
    bound: float = schema.get(key, default)
    exclusive: bool | float = schema.get("exclusive" + key.title(), False)
    if isinstance(exclusive, bool):
        value, edge = bound, sign if exclusive else 0
    else:
        value, edge = (max if lower else min)((bound, 0), (exclusive, sign))
    if not integer or value == default:
        return value, edge
    # Integer ranges start and end on whole numbers, e.g. x < 5 means x <= 4.
    if lower:
        return (floor(value) + 1 if edge else ceil(value)), 0
    return (ceil(value) - 1 if edge else floor(value)), 0


def tighter_number(key: str, old: Object, new: Object) -> bool:
    """Compare effective ends even if the keyword changed from inclusive to exclusive."""
    lower = key in {"minimum", "exclusiveMinimum"}
    integer = old.get("type") == new.get("type") == "integer"
    first = _numeric_bound(old, lower=lower, integer=integer)
    second = _numeric_bound(new, lower=lower, integer=integer)
    return second > first if lower else second < first


def _interval(schema: Object, kind: str) -> tuple[Endpoint, Endpoint]:
    if kind in {"integer", "number"}:
        return _numeric_bound(schema, lower=True, integer=kind == "integer"), _numeric_bound(
            schema, lower=False, integer=kind == "integer"
        )
    if kind in _SIZE:
        low, high = _SIZE[kind]
        minimum: float = schema.get(low, 0)
        maximum: float = schema.get(high, inf)
        return (minimum, 0), (maximum, 0)
    return (-inf, 0), (inf, 0)


def _shared(left: Object, right: Object, kind: str) -> tuple[Endpoint, Endpoint]:
    low, high = _interval(left, kind)
    start, end = _interval(right, kind)
    return max(low, start), min(high, end)


def _disjoint_values(left: Object, right: Object) -> bool:
    spans = (_shared(left, right, kind) for kind in _types(left) & _types(right))
    if all(low > high for low, high in spans):
        return True
    first, second = _literals(left), _literals(right)
    return first is not None and second is not None and not any(_same_value(a, b) for a in first for b in second)


def _conjuncts(branch: object, resolve: Resolve) -> Iterator[Object]:
    """Walk only allOf edges, visiting a reused or recursive definition once per intersection."""
    pending = [branch]
    visited: set[int] = set()
    while pending:
        raw = pending.pop()
        if id(raw) in visited:
            continue
        visited.add(id(raw))
        schema = resolve(raw)
        if schema is False:
            yield {"enum": []}  # An explicitly forbidden value leaves an empty intersection.
            return
        if isinstance(schema, dict):
            yield schema
            pending.extend(schema.get("allOf", []))


def _common_bounds(parts: list[Object]) -> Object:
    bounds: Object = {}
    for low, high in _SIZE.values():
        if starts := [part[low] for part in parts if low in part]:
            bounds[low] = max(starts)
        if ends := [part[high] for part in parts if high in part]:
            bounds[high] = min(ends)
    for lower, name in ((True, "minimum"), (False, "maximum")):
        endpoints = (_numeric_bound(part, lower=lower, integer=False) for part in parts)
        value, edge = (max if lower else min)(endpoints)
        if value not in {inf, -inf}:
            bounds["exclusive" + name.title() if edge else name] = value
    return bounds


def _values(schemas: Iterable[Object]) -> Object:
    """Intersect the types, literal choices and bounds used for oneOf overlap checks."""
    parts = [schema for schema in schemas if not _DOMAIN.isdisjoint(schema)]
    if not parts:
        return {}
    if len(parts) == 1:
        return normalize_types({key: value for key, value in parts[0].items() if key in _DOMAIN})
    result = _common_bounds(parts)
    allowed = set(_TYPES)
    choices: list[object] | None = None
    for part in parts:
        allowed.intersection_update(_types(part))
        if (values := _literals(part)) is not None:
            choices = values if choices is None else [v for v in choices if any(_same_value(v, w) for w in values)]
    if allowed != _TYPES:
        result["type"] = sorted(allowed)
    if choices is not None:
        result["enum"] = choices
    return normalize_types(result)


def _property(schema: Object, name: str | None) -> Object:
    """Look up a named or additional field in a combined alternative."""
    return schema["properties"].get(name, schema["additionalProperties"])


def _alternative(branch: object, resolve: Resolve) -> Object:
    """Combine allOf rules for one branch, keeping each additionalProperties rule in its original scope."""
    parts = list(_conjuncts(branch, resolve))
    required = {name for part in parts for name in part.get("required", [])}
    names = {name for part in parts for name in part.get("properties", {})}

    def field(name: str | None) -> Object:
        # A pattern may allow a field otherwise excluded by additionalProperties.
        rules = (
            part.get("properties", {}).get(name, part.get("additionalProperties", True))
            for part in parts
            if name in part.get("properties", {}) or not part.get("patternProperties")
        )
        return _values(node for rule in rules for node in _conjuncts(rule, resolve))

    return {
        **_values(parts),
        "required": sorted(required),
        "properties": {name: field(name) for name in names},
        "additionalProperties": field(None),
    }


def _may_overlap(left: Object, right: Object) -> bool:
    if _disjoint_values(left, right):
        return False
    if _types(left) & _types(right) == {"object"}:
        for name in set(left["required"]) | set(right["required"]):
            if _disjoint_values(_property(left, name), _property(right, name)):
                return False
    return True


def _gained_values(previous: Object, current: Object, peer: Object) -> bool:
    """Check if the shared set grew, including where a partial overlap already existed."""
    if (original := _literals(previous)) is not None:
        candidates = _literals(current) or _literals(peer)
        if candidates is None:
            return True
        added = [v for v in candidates if not any(_same_value(v, old) for old in original)]
        return bool(added) and not _disjoint_values({**current, "enum": added}, peer)
    original_types = _types(previous)
    for kind in _types(current) & _types(peer):
        start, end = _shared(current, peer, kind)
        low, high = _interval(previous, kind)
        if start <= end and (kind not in original_types or start < low or end > high):
            return True
    return False


def _gained_property(previous: Object, current: Object, peer: Object) -> bool:
    """Only omission depends on required. Supplied optional values must also match exactly once."""
    required = set(current.get("required", [])) | set(peer.get("required", []))
    if set(previous["required"]) - required:
        return True
    names = previous["properties"].keys() | current.get("properties", {}).keys() | peer.get("properties", {}).keys()
    for name in (*names, None):
        old, new = _property(previous, name), _property(current, name)
        if not old or _same_value(old, new):
            continue
        other = _property(peer, name)
        if not _disjoint_values(new, other) and _gained_values(old, new, other):
            return True
    return False


def _new_match(previous: Object, current: Object, peer: Object) -> bool:
    if not _may_overlap(current, peer):
        return False
    if not _may_overlap(previous, peer) or _gained_values(previous, current, peer):
        return True
    return "object" in _types(current) & _types(peer) and _gained_property(previous, current, peer)


def one_of_conflicts(edits: dict[str, tuple[object, object]], before: Resolve, after: Resolve) -> set[str]:
    """Find choices that can newly match inputs of another, retained choice."""
    choices = {name: (_alternative(old, before), _alternative(new, after)) for name, (old, new) in edits.items()}
    return {
        name
        for name, (previous, current) in choices.items()
        if not _same_value(previous, current)
        and any(
            peer != name and _new_match(previous, current, old) and _may_overlap(current, new)
            for peer, (old, new) in choices.items()
        )
    }
