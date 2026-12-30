"""Compare OpenAPI contract fields and flag changes that deserve client review."""

import json
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import zip_longest

from .contracts import NAME_MAPS, Contract, escape
from .inputs import Object
from .schemas import NUMERIC_BOUNDS, normalize_types, one_of_conflicts, tighter_number

RANK = {"breaking": 0, "review": 1, "additive": 2}
_DOCS = frozenset(
    {"description", "summary", "example", "examples", "title", "externalDocs", "tags", "x-speakeasy-enum-descriptions"}
)
_ANNOTATIONS = _DOCS | {"$comment", "$defs", "$id", "$schema", "default", "deprecated", "readOnly", "writeOnly", "xml"}
_SET_FIELDS = frozenset({"enum", "required", "type", "security", "x-cribl-api-context"})
_VALUE_FIELDS = NUMERIC_BOUNDS | {"default", "const"}
_COMPOSITION = frozenset({"anyOf", "oneOf", "allOf"})
_LOWER_BOUNDS = frozenset({"minLength", "minItems", "minProperties", "minContains"})
_UPPER_BOUNDS = frozenset({"maxLength", "maxItems", "maxProperties", "maxContains"})
_BOUNDS = _LOWER_BOUNDS | _UPPER_BOUNDS
_IMPLICIT_MINIMUM = {"minLength": 0, "minItems": 0, "minProperties": 0, "minContains": 1}
_SCHEMA_FIELDS = frozenset({"schema", "items", "contains", "propertyNames", "unevaluatedItems", "unevaluatedProperties"})
_MISSING = object()
_PREVIEW = 180
type Path = tuple[str, ...]


def highest(risks: list[str]) -> str:
    """Pick the most consequential signal for a review group."""
    return min(risks, key=RANK.__getitem__)


def _compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _normalize_numbers(value: object) -> object:
    """JSON Schema treats 1 and 1.0 as equal at any depth. Preserve strings and booleans."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, list):
        return [_normalize_numbers(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_numbers(item) for key, item in value.items()}
    return value


def _canonical(value: object) -> str:
    return _compact(_normalize_numbers(value))


def _short(value: object, contract: Contract, *, literal: bool = False) -> str | None:
    if value is _MISSING:
        return None
    if literal or not isinstance(value, dict):
        text = _compact(value)
    else:
        ref = value.get("$ref")
        definition = contract.definition(value) if ref else value
        text = f"{ref} " if ref else ""
        if isinstance(definition, dict):
            fields = ("operationId", "type", "enum", "default", "required", "nullable", "format")
            text += " ".join(f"{k}={_compact(definition[k])}" for k in fields if k in definition)
            if props := definition.get("properties"):
                text += f" properties={','.join(sorted(props))}"
            if not text:
                text = f"object({','.join(sorted(value))})"
    return text[:_PREVIEW] + "…" if len(text) > _PREVIEW else text


@dataclass(frozen=True, slots=True)
class Change:
    """One field-level change, relative to an operation or a named component."""

    location: str
    risk: str
    reason: str
    before: str | None
    after: str | None


def _input_risk(old: object, new: object) -> tuple[str, str]:
    if old is _MISSING and isinstance(new, dict):
        if new.get("required"):
            return "breaking", "required input added"
        return "additive", "optional input added"
    if new is _MISSING:
        return "breaking", "input removed"
    return "review", "input changed"


def _constraint(key: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    if key == "required":
        if new is True or ("request" in roles and new is not _MISSING and new is not False):
            return "breaking", "new required input"
        if roles.intersection({"response", "error"}) and (new is _MISSING or new is False):
            return "breaking", "response guarantee removed"
        return "review", "required fields changed"
    if "request" in roles and new is _MISSING:
        return "breaking", "request enum narrowed"
    if roles.intersection({"response", "error"}) and old is _MISSING:
        return "review", "new response value may need SDK support"
    return "review", "enum changed"


def _tighter_bound(key: str, old: object, new: object) -> bool:
    """Compare length, count and size limits with their implicit defaults."""
    if not isinstance(new, int | float):
        return False
    if old is _MISSING and key in _IMPLICIT_MINIMUM:
        old = _IMPLICIT_MINIMUM[key]
    if old is _MISSING or isinstance(old, bool):
        return True
    if not isinstance(old, int | float):
        return False
    return new > old if key in _LOWER_BOUNDS else new < old


def _constrains(value: object) -> bool:
    """Recognize Boolean and annotation-only schemas without attempting general schema equivalence."""
    return value is False or (isinstance(value, dict) and any(not key.startswith("x-") for key in value.keys() - _ANNOTATIONS))


def _restricts_composition(keyword: str, branches: list[object]) -> bool:
    """A catch-all satisfies anyOf. For oneOf it must be the only possible match."""
    if keyword == "allOf":
        return any(map(_constrains, branches))
    if keyword == "anyOf":
        return all(map(_constrains, branches))
    possible = [branch for branch in branches if branch is not False]
    return len(possible) != 1 or _constrains(possible[0])


def _request_constraint(key: str, old: object, new: object) -> str | None:
    unrestricted = old is True or (old is _MISSING and key in {"items", "schema", "propertyNames", "unevaluatedItems"})
    if key in _SCHEMA_FIELDS and (new is False or (unrestricted and _constrains(new))):
        return "request schema rejects every value" if new is False else "request schema restricted"
    if key == "pattern" and isinstance(new, str) and new not in {"", ".*"}:
        action = "new" if old is _MISSING else "changed"
        return f"{action} request pattern may restrict strings"
    if key in _BOUNDS and _tighter_bound(key, old, new):
        return f"request {key} tightened"
    if key == "uniqueItems" and new is True and old is not True:
        return "request array items must be unique"
    if key in _COMPOSITION and old is _MISSING and isinstance(new, list) and _restricts_composition(key, new):
        return f"request {key} constraint added"
    return None


def _field_risk(key: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    if "request" in roles and (reason := _request_constraint(key, old, new)):
        return "breaking", reason
    if key in {"required", "enum"}:
        return _constraint(key, old, new, roles)
    if key in {"type", "const", "nullable", "discriminator", "additionalProperties"}:
        return "breaking", f"{key} changed"
    if key in {"operationId", "x-speakeasy-name-override", "x-speakeasy-group"}:
        reason = "generated SDK name changed"
    elif key == "deprecated" and new is True:
        reason = "newly deprecated"
    elif key == "security":
        reason = "authentication requirements changed"
    else:
        reason = "API or SDK metadata changed" if key.startswith("x-") else f"{key} changed"
    return "review", reason


def _property_risk(old: object, new: object) -> tuple[str, str]:
    if new is _MISSING:
        return "breaking", "field removed"
    if old is _MISSING:
        return "additive", "field added"
    return "breaking", "field schema changed"


def _branch_risk(parent: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    if "request" in roles:
        if old is not _MISSING and new is False:
            return "breaking", "request schema branch disabled"
        if parent == "allOf" and old is _MISSING and _constrains(new):
            return "breaking", "request allOf constraint added"
        if old is True and _constrains(new):
            return "breaking", "request schema branch restricted"
        if parent != "allOf" and new is _MISSING and old is not False:
            return "breaking", "accepted schema branch removed"
    return "review", f"{parent} branch changed"


def _risk(key: str, container: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    """Only actual map members and alternatives inherit their container's semantics."""
    if container == "responses":
        return _response_risk(key, new)
    if container == "properties":
        return _property_risk(old, new)
    if container in _COMPOSITION:
        return _branch_risk(container, old, new, roles)
    if container in {"content", "headers"} and new is _MISSING:
        return "breaking", "media type or header removed"
    if container == "parameters" or (not container and key == "requestBody"):
        return _input_risk(old, new)
    # Each dependency set has required-field semantics regardless of its trigger name.
    keyword = {"dependentRequired": "required", "prefixItems": "items"}.get(container, key)
    return _field_risk(keyword, old, new, roles)


def _response_risk(code: str, new: object) -> tuple[str, str]:
    if new is _MISSING and code.startswith("2"):
        return "breaking", "success status removed"
    return "review", "response status removed" if new is _MISSING else "response status added"


def _branch_shape(value: object, *, names: bool = False) -> object:
    """Match inline contracts independently of prose, preserving data and arbitrary names."""
    if isinstance(value, list):
        return [_branch_shape(item) for item in value]
    if not isinstance(value, dict):
        return value
    if names:
        return {name: _branch_shape(child) for name, child in value.items()}
    shape: Object = {}
    for key, child in normalize_types(value).items():
        if key in _DOCS or key == "$defs":
            continue
        if key in {"const", "default"}:
            shape[key] = child
        elif key == "dependentRequired" and isinstance(child, dict):
            shape[key] = {name: sorted(values) for name, values in child.items()}
        elif key in _SET_FIELDS and isinstance(child, list):
            # Enum members can be literal objects with keys such as "description".
            shape[key] = sorted(child, key=_canonical)
        elif key in _COMPOSITION and isinstance(child, list):
            shape[key] = sorted((_branch_shape(branch) for branch in child), key=_canonical)
        else:
            shape[key] = _branch_shape(child, names=key in NAME_MAPS)
    return shape


def _shape_key(branch: object) -> str:
    return _canonical(_branch_shape(branch))


def _tag_key(branch: object) -> str | None:
    """Prefer references and literal tags over a shared type such as object."""
    if not isinstance(branch, dict):
        return None
    if isinstance(ref := branch.get("$ref"), str):
        return ref
    constants: Object = {}
    singletons: Object = {}
    for name, schema in branch.get("properties", {}).items():
        if isinstance(schema, dict):
            if "const" in schema:
                constants[name] = schema["const"]
            elif isinstance(values := schema.get("enum"), list) and len(values) == 1:
                singletons[name] = values[0]
    return _canonical(constants or singletons) if constants or singletons else None


def _type_key(branch: object) -> str | None:
    if not isinstance(branch, dict):
        return None
    kind = normalize_types(branch).get("type")
    if kind:
        return _canonical(sorted(kind) if isinstance(kind, list) else [kind])
    if "properties" in branch:
        return _canonical(sorted(branch["properties"]))
    return None


def _branch_pairs(old: list[object], new: list[object]) -> Iterator[tuple[int | None, int | None]]:
    """Pair exact matches before edits, retaining duplicates and deterministic tie order."""
    removed, added = set(range(len(old))), set(range(len(new)))
    for identity in (_shape_key, _tag_key, _type_key):
        if not removed or not added:
            break
        positions: dict[str, deque[int]] = defaultdict(deque)
        for i in sorted(removed):
            if (key := identity(old[i])) is not None:
                positions[key].append(i)
        for j in sorted(added):
            if (key := identity(new[j])) is not None and (matches := positions.get(key)):
                i = matches.popleft()
                removed.remove(i)
                added.remove(j)
                yield i, j
    yield from zip_longest(sorted(removed), sorted(added))


def _branch_edits(old: list[object], new: list[object]) -> Iterator[tuple[str, object, object]]:
    """Use reference names when unambiguous, otherwise preserve positions and duplicates."""
    if all(isinstance(v, dict) and "$ref" in v for v in old + new):
        left, right = ({v["$ref"]: v for v in branch if isinstance(v, dict)} for branch in (old, new))
        if len(left) == len(old) and len(right) == len(new):
            for ref in sorted(left.keys() | right.keys()):
                yield ref, left.get(ref, _MISSING), right.get(ref, _MISSING)
            return

    for i, j in _branch_pairs(old, new):
        yield str(j if j is not None else i), old[i] if i is not None else _MISSING, new[j] if j is not None else _MISSING


@dataclass(slots=True)
class Diff:
    """Compare a pair of subjects. Do not expand arbitrary graphs recursively."""

    before: Contract
    after: Contract
    roles: set[str]
    documentation_changed: bool = field(default=False, init=False)
    _active_refs: set[tuple[str | int, str | int]] = field(default_factory=set, init=False)

    def _roles_at(self, path: Path) -> set[str]:
        if path and path[0] in {"parameters", "requestBody"}:
            return {"request"}
        if path and path[0] == "responses":
            return {"response"}
        return self.roles

    def _change(
        self, path: Path, old: object, new: object, signal: tuple[str, str] | None = None, *, container: str = ""
    ) -> Change:
        literal = not container and path[-1] in {"default", "const", "enum"}
        if not container and path[-1] in _COMPOSITION and isinstance(new, list):
            definition = [self.after.definition(branch) for branch in new]
        else:
            definition = new if literal else self.after.definition(new)
        previous = self.before.definition(old) if container in _COMPOSITION or container == "prefixItems" else old
        risk, reason = signal or _risk(path[-1], container, previous, definition, self._roles_at(path))
        return Change(
            "/" + "/".join(map(escape, path)),
            risk,
            reason,
            _short(old, self.before, literal=literal),
            _short(new, self.after, literal=literal),
        )

    def _reference(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        """Compare a moved definition once per path, including recursive schema pairs."""
        # A recursive edge has its own wrapper object but names the same target.
        pair = (old.get("$ref", id(old)), new.get("$ref", id(new)))
        if pair in self._active_refs:
            # Sibling constraints still belong to this particular occurrence.
            yield from self.walk(
                {k: v for k, v in old.items() if k != "$ref"},
                {k: v for k, v in new.items() if k != "$ref"},
                path,
            )
            return
        left = self.before.definition(old)
        right = self.after.definition(new)
        signal = ("review", "schema reference changed")
        is_request = "request" in self._roles_at(path)
        if is_request and right is False and left is not False:
            signal = ("breaking", "request schema rejects every value")
        elif isinstance(left, dict) and isinstance(right, dict) and "enum" in right:
            removed = set(map(_canonical, left.get("enum", []))) - set(map(_canonical, right["enum"]))
            if is_request and ("enum" not in left or removed):
                signal = ("breaking", "schema change restricts accepted values")
        yield self._change((*path, "$ref"), old, new, signal)
        if left is None or right is None:
            return
        self._active_refs.add(pair)
        try:
            yield from self.walk(left, right, path)
        finally:
            self._active_refs.remove(pair)

    def _value(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        """Keep literal payloads intact and compare numeric limits with their paired keywords."""
        key = path[-1]
        left, right = old.get(key, _MISSING), new.get(key, _MISSING)
        if left is not _MISSING and right is not _MISSING and _canonical(left) == _canonical(right):
            return
        signal = None
        if (
            key in NUMERIC_BOUNDS
            and right is not _MISSING
            and "request" in self._roles_at(path)
            and tighter_number(key, old, new)
        ):
            signal = ("breaking", f"request {key} tightened")
        yield self._change(path, left, right, signal)

    def _array_rule(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        """Compare tuple positions against the appropriate tail and account for implicit match counts."""
        key = path[-1]
        if key == "prefixItems":
            a, b = old.get(key, []), new.get(key, [])
            for i in range(max(len(a), len(b))):
                first = a[i] if i < len(a) else old.get("items", True)
                second = b[i] if i < len(b) else new.get("items", True)
                yield from self.walk(first, second, (*path, str(i)), container=key)
            return
        left, right = old.get(key, _MISSING), new.get(key, _MISSING)
        if "request" in self._roles_at(path) and "contains" in new:
            if key == "contains" and left is _MISSING:
                limited = new.get("minContains", 1) > 0 or ("maxContains" in new and self.after.definition(right) is not False)
                signal = ("breaking", "request array match count restricted") if limited else ("review", "contains changed")
                yield self._change(path, left, right, signal)
                return
            if key == "minContains" and left == 0 and right is _MISSING:
                yield self._change(path, left, right, ("breaking", "request minContains defaults to one"))
                return
        yield from self.walk(left, right, path)

    def _named(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        """Map keys are user-defined names, even when they match schema keywords."""
        for key in sorted(old.keys() | new.keys()):
            left, right = old.get(key, _MISSING), new.get(key, _MISSING)
            child = (*path, key)
            if path[-1] == "dependentRequired":
                yield from self._members(child, left, right, container="dependentRequired")
            else:
                yield from self.walk(left, right, child, container=path[-1])

    def _mapping(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        if old.get("$ref") != new.get("$ref"):
            yield from self._reference(path, old, new)
            return
        old, new = normalize_types(old), normalize_types(new)
        # Referenced $defs entries are compared by their exact pointer in the dependency index.
        for key in sorted((old.keys() | new.keys()) - {"$ref", "$defs"}):
            left, right = old.get(key, _MISSING), new.get(key, _MISSING)
            child = (*path, key)
            if key in _DOCS:
                self.documentation_changed |= left != right
            elif key in {"prefixItems", "contains", "minContains"}:
                yield from self._array_rule(child, old, new)
            elif key in _VALUE_FIELDS:
                yield from self._value(child, old, new)
            elif key in NAME_MAPS and (isinstance(left, dict) or isinstance(right, dict)):
                yield from self._named(child, left if left is not _MISSING else {}, right if right is not _MISSING else {})
            elif key in _SET_FIELDS and (isinstance(left, list) or isinstance(right, list)):
                yield from self._members(child, left, right)
            else:
                yield from self.walk(left, right, child)

    def _members(self, path: Path, old: object, new: object, *, container: str = "") -> Iterator[Change]:
        # Adding the first enum constrains an unrestricted field. Removing the
        # entire enum has the opposite meaning to removing one member.
        if not container and path[-1] != "required" and (old is _MISSING or new is _MISSING):
            signal = ("review", "enum changed") if path[-1] == "enum" else None
            if path[-1] == "enum" and new is not _MISSING and "request" in self._roles_at(path):
                signal = ("breaking", "new enum restricts accepted values")
            yield self._change(path, old, new, signal)
            return
        if old is _MISSING:
            old = []
        if new is _MISSING:
            new = []
        if not isinstance(old, list) or not isinstance(new, list):
            yield self._change(path, old, new, container=container)
            return
        left = {_canonical(v): v for v in old}
        right = {_canonical(v): v for v in new}
        for key in sorted(left.keys() ^ right.keys()):
            yield self._change(path, left.get(key, _MISSING), right.get(key, _MISSING), container=container)

    def _branches(self, path: Path, old: list[object], new: list[object]) -> Iterator[Change]:
        """Match stable alternatives first, then diff edits and unmatched additions or removals."""
        edits = list(_branch_edits(old, new))
        conflicts: set[str] = set()
        if path[-1] == "oneOf" and "request" in self._roles_at(path):
            # A new alternative used to accept nothing. A removed one can no longer match.
            choices = {key: (False if a is _MISSING else a, b) for key, a, b in edits if b is not _MISSING}
            conflicts = one_of_conflicts(choices, self.before.definition, self.after.definition)
        for name, left, right in edits:
            child = (*path, name)
            if name in conflicts:
                action = "new" if left is _MISSING else "widened"
                signal = ("breaking", f"{action} oneOf branch may overlap existing inputs")
                yield self._change(child, left, right, signal, container=path[-1])
                if not isinstance(left, dict) or not isinstance(right, dict):
                    continue
            yield from self.walk(left, right, child, container=path[-1])

    def walk(self, old: object, new: object, path: Path = (), *, container: str = "") -> Iterator[Change]:
        """Compare named maps, unordered schema constraints and ordered arrays separately."""
        if old is new:
            return
        if isinstance(old, dict) and isinstance(new, dict):
            yield from self._mapping(path, old, new)
        elif isinstance(old, list) and isinstance(new, list):
            if path and not container and path[-1] in _COMPOSITION:
                yield from self._branches(path, old, new)
            elif len(old) != len(new):
                yield self._change(path, old, new)
            else:
                for i, (a, b) in enumerate(zip(old, new, strict=True)):
                    yield from self.walk(a, b, (*path, str(i)))
        elif type(old) is not type(new) or old != new:
            yield self._change(path or ("schema",), old, new, container=container)
