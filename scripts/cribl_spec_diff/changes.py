"""Compare OpenAPI contract fields and flag changes that deserve client review."""

import json
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import zip_longest

from .contracts import NAME_MAPS, Contract, escape
from .inputs import Object

RANK = {"breaking": 0, "review": 1, "additive": 2}
_DOCS = frozenset(
    {"description", "summary", "example", "examples", "title", "externalDocs", "tags", "x-speakeasy-enum-descriptions"}
)
_SET_FIELDS = frozenset({"enum", "required", "type", "security", "x-cribl-api-context"})
_COMPOSITION = frozenset({"anyOf", "oneOf", "allOf"})
_MISSING = object()
_PREVIEW = 180
type Path = tuple[str, ...]


def highest(risks: list[str]) -> str:
    """Pick the most consequential signal for a review group."""
    return min(risks, key=RANK.__getitem__)


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _short(value: object, contract: Contract, *, literal: bool = False) -> str | None:
    if value is _MISSING:
        return None
    if literal or not isinstance(value, dict):
        text = _canonical(value)
    else:
        ref = value.get("$ref")
        definition = contract.definition(value) if ref else value
        text = f"{ref} " if ref else ""
        if isinstance(definition, dict):
            fields = ("operationId", "type", "enum", "default", "required", "nullable", "format")
            text += " ".join(f"{k}={_canonical(definition[k])}" for k in fields if k in definition)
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


def _field_risk(key: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    if key in {"required", "enum"}:
        return _constraint(key, old, new, roles)
    if key in {"type", "const", "nullable", "discriminator", "additionalProperties"}:
        return "breaking", f"{key} changed"
    if key in {"operationId", "x-speakeasy-name-override", "x-speakeasy-group"}:
        return "review", "generated SDK name changed"
    if key == "deprecated" and new is True:
        return "review", "newly deprecated"
    if key == "security":
        return "review", "authentication requirements changed"
    return "review", "API or SDK metadata changed" if key.startswith("x-") else f"{key} changed"


def _schema_member_risk(parent: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    if parent == "properties":
        if new is _MISSING:
            return "breaking", "field removed"
        if old is _MISSING:
            return "additive", "field added"
        return "breaking", "field schema changed"
    if parent != "allOf" and new is _MISSING and "request" in roles:
        return "breaking", "accepted schema branch removed"
    return "review", f"{parent} branch changed"


def _risk(key: str, container: str, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    """Only actual map members and alternatives inherit their container's semantics."""
    if container == "responses":
        if new is _MISSING and key.startswith("2"):
            return "breaking", "success status removed"
        return "review", "response status removed" if new is _MISSING else "response status added"
    if container == "properties" or container in _COMPOSITION:
        return _schema_member_risk(container, old, new, roles)
    if container in {"content", "headers"} and new is _MISSING:
        return "breaking", "media type or header removed"
    if container == "parameters" or (not container and key == "requestBody"):
        return _input_risk(old, new)
    return _field_risk(key, old, new, roles)


def _branch_shape(value: object, *, names: bool = False) -> object:
    """Match inline contracts independently of prose, preserving data and arbitrary names."""
    if isinstance(value, list):
        return [_branch_shape(item) for item in value]
    if not isinstance(value, dict):
        return value
    if names:
        return {name: _branch_shape(child) for name, child in value.items()}
    shape: Object = {}
    for key, child in value.items():
        if key in _DOCS:
            continue
        if key in {"const", "default"}:
            shape[key] = child
        elif key in _SET_FIELDS and isinstance(child, list):
            # Enum members can be literal objects with keys such as "description".
            shape[key] = sorted(child, key=_canonical)
        elif key in _COMPOSITION and isinstance(child, list):
            shape[key] = sorted((_branch_shape(branch) for branch in child), key=_canonical)
        else:
            shape[key] = _branch_shape(child, names=key in NAME_MAPS)
    return shape


@dataclass(slots=True)
class Diff:
    """Compare a pair of subjects. Do not expand arbitrary graphs recursively."""

    before: Contract
    after: Contract
    roles: set[str]
    documentation_changed: bool = field(default=False, init=False)
    _active_refs: set[tuple[str | int, str | int]] = field(default_factory=set, init=False)

    def _change(
        self, path: Path, old: object, new: object, signal: tuple[str, str] | None = None, *, container: str = ""
    ) -> Change:
        roles = self.roles
        if path[0] in {"parameters", "requestBody"}:
            roles = {"request"}
        elif path[0] == "responses":
            roles = {"response"}
        literal = not container and path[-1] in {"default", "const", "enum"}
        definition = new if literal else self.after.definition(new)
        risk, reason = signal or _risk(path[-1], container, old, definition, roles)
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
        is_request = "request" in self.roles or (path and path[0] in {"requestBody", "parameters"})
        if isinstance(left, dict) and isinstance(right, dict) and "enum" in right:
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

    def _mapping(self, path: Path, old: Object, new: Object, *, names: bool) -> Iterator[Change]:
        if not names and old.get("$ref") != new.get("$ref"):
            yield from self._reference(path, old, new)
            return
        for key in sorted(old.keys() | new.keys()):
            left, right = old.get(key, _MISSING), new.get(key, _MISSING)
            if not names and key == "$ref":
                continue
            if not names and key in _DOCS:
                self.documentation_changed |= left != right
                continue
            child = (*path, key)
            if not names and key in {"default", "const"}:
                # These values are payloads. Keys like "description" are data here.
                if left is _MISSING or right is _MISSING or _canonical(left) != _canonical(right):
                    yield self._change(child, left, right)
            elif not names and key in NAME_MAPS and (isinstance(left, dict) or isinstance(right, dict)):
                yield from self._mapping(
                    child, left if left is not _MISSING else {}, right if right is not _MISSING else {}, names=True
                )
            elif not names and key in _SET_FIELDS and (isinstance(left, list) or isinstance(right, list)):
                yield from self._members(child, left, right)
            else:
                yield from self.walk(left, right, child, container=path[-1] if names else "")

    def _members(self, path: Path, old: object, new: object) -> Iterator[Change]:
        # Adding the first enum constrains an unrestricted field. Removing the
        # entire enum has the opposite meaning to removing one member.
        if path[-1] != "required" and (old is _MISSING or new is _MISSING):
            signal = ("review", "enum changed") if path[-1] == "enum" else None
            if (
                path[-1] == "enum"
                and new is not _MISSING
                and ("request" in self.roles or path[0] in {"requestBody", "parameters"})
            ):
                signal = ("breaking", "new enum restricts accepted values")
            yield self._change(path, old, new, signal)
            return
        if old is _MISSING:
            old = []
        if new is _MISSING:
            new = []
        if not isinstance(old, list) or not isinstance(new, list):
            yield self._change(path, old, new)
            return
        left = {_canonical(v): v for v in old}
        right = {_canonical(v): v for v in new}
        for key in sorted(left.keys() ^ right.keys()):
            yield self._change(path, left.get(key, _MISSING), right.get(key, _MISSING))

    def _branches(self, path: Path, old: list[object], new: list[object]) -> Iterator[Change]:
        """Match stable alternatives first, then diff edits and unmatched additions or removals."""
        if all(isinstance(v, dict) and "$ref" in v for v in old + new):
            left, right = ({v["$ref"]: v for v in branch if isinstance(v, dict)} for branch in (old, new))
            if len(left) == len(old) and len(right) == len(new):
                yield from self._mapping(path, left, right, names=True)
                return

        # A queue per shape preserves repeated alternatives, which matter for oneOf.
        positions: dict[str, deque[int]] = defaultdict(deque)
        for i, branch in enumerate(old):
            positions[_canonical(_branch_shape(branch))].append(i)
        added: list[int] = []
        for j, branch in enumerate(new):
            matches = positions.get(_canonical(_branch_shape(branch)))
            if matches:
                yield from self.walk(old[matches.popleft()], branch, (*path, str(j)))
            else:
                added.append(j)

        removed = sorted(i for indices in positions.values() for i in indices)
        for i, j in zip_longest(removed, added):
            yield from self.walk(
                old[i] if i is not None else _MISSING,
                new[j] if j is not None else _MISSING,
                (*path, str(j if j is not None else i)),
                container=path[-1],
            )

    def walk(self, old: object, new: object, path: Path = (), *, container: str = "") -> Iterator[Change]:
        """Compare named maps, unordered schema constraints and ordered arrays separately."""
        if old is new:
            return
        if isinstance(old, dict) and isinstance(new, dict):
            yield from self._mapping(path, old, new, names=False)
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
