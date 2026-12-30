"""Compare OpenAPI contract fields and flag changes that deserve client review."""

import json
from collections.abc import Iterator
from dataclasses import dataclass, field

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
        definition = contract.components.get(ref, value) if ref else value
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


def _risk(path: Path, old: object, new: object, roles: set[str]) -> tuple[str, str]:
    """Classify directional compatibility conservatively. Review covers ambiguous changes."""
    key = path[-1]
    parent = path[-2] if len(path) > 1 else ""
    if parent == "responses":
        if new is _MISSING and key.startswith("2"):
            return "breaking", "success status removed"
        return "review", "response status removed" if new is _MISSING else "response status added"
    if parent == "properties" or parent in _COMPOSITION:
        return _schema_member_risk(parent, old, new, roles)
    if parent in {"content", "headers"} and new is _MISSING:
        return "breaking", "media type or header removed"
    if parent == "parameters" or key == "requestBody":
        return _input_risk(old, new)
    return _field_risk(key, old, new, roles)


def _branch_key(value: object) -> str:
    """Match referenced branches by identity, avoiding positional cascades on insertion."""
    if isinstance(value, dict) and "$ref" in value:
        return str(value["$ref"])
    return _canonical(value)


@dataclass(slots=True)
class Diff:
    """Compare a pair of subjects. Do not expand arbitrary graphs recursively."""

    before: Contract
    after: Contract
    roles: set[str]
    documentation_changed: bool = field(default=False, init=False)

    def _change(self, path: Path, old: object, new: object, signal: tuple[str, str] | None = None) -> Change:
        roles = self.roles
        if path[0] in {"parameters", "requestBody"}:
            roles = {"request"}
        elif path[0] == "responses":
            roles = {"response"}
        definition = self.after.components.get(new.get("$ref"), new) if isinstance(new, dict) else new
        risk, reason = signal or _risk(path, old, definition, roles)
        literal = path[-1] in {"default", "const", "enum"}
        return Change(
            "/" + "/".join(map(escape, path)),
            risk,
            reason,
            _short(old, self.before, literal=literal),
            _short(new, self.after, literal=literal),
        )

    def _reference(self, path: Path, old: Object, new: Object) -> Iterator[Change]:
        """Include the target's shape when a field moves between inline and named schemas."""
        left = self.before.components.get(old.get("$ref"), old)
        right = self.after.components.get(new.get("$ref"), new)
        signal = ("review", "schema reference changed")
        is_request = "request" in self.roles or (path and path[0] in {"requestBody", "parameters"})
        if isinstance(left, dict) and isinstance(right, dict):
            if left.get("type") != right.get("type") or left.get("properties", {}).keys() - right.get("properties", {}).keys():
                signal = ("breaking", "reference changes the type or removes fields")
            elif (
                "enum" in right
                and is_request
                and ("enum" not in left or set(map(_canonical, left["enum"])) - set(map(_canonical, right["enum"])))
            ):
                signal = ("breaking", "schema change restricts accepted values")
        yield self._change((*path, "$ref"), old, new, signal)
        if isinstance(left, dict) and isinstance(right, dict):
            # Show exactly which values disappeared even for enums longer than the previews.
            if "enum" in left and "enum" in right:
                yield from self._members((*path, "enum"), left["enum"], right["enum"])
            if isinstance(left.get("required"), list) or isinstance(right.get("required"), list):
                yield from self._members((*path, "required"), left.get("required", []), right.get("required", []))

    def _mapping(self, path: Path, old: Object, new: Object, *, names: bool) -> Iterator[Change]:
        if not names and old.get("$ref") != new.get("$ref"):
            yield from self._reference(path, old, new)
            if "$ref" not in old or "$ref" not in new:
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
                yield from self.walk(
                    left if left is not _MISSING else {}, right if right is not _MISSING else {}, child, names=True
                )
            elif not names and key in _SET_FIELDS and (isinstance(left, list) or isinstance(right, list)):
                yield from self._members(child, left, right)
            else:
                yield from self.walk(left, right, child)

    def _members(self, path: Path, old: object, new: object) -> Iterator[Change]:
        # Adding the first enum constrains an unrestricted field. Removing the
        # entire enum has the opposite meaning to removing one member.
        if path[-1] != "required" and (old is _MISSING or new is _MISSING):
            signal = ("review", f"{path[-1]} changed")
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

    def walk(self, old: object, new: object, path: Path = (), *, names: bool = False) -> Iterator[Change]:
        """Compare named maps, unordered schema constraints and ordered arrays separately."""
        if old is new:
            return
        if isinstance(old, dict) and isinstance(new, dict):
            yield from self._mapping(path, old, new, names=names)
        elif isinstance(old, list) and isinstance(new, list):
            if path and path[-1] in _COMPOSITION:
                old, new = sorted(old, key=_branch_key), sorted(new, key=_branch_key)
                if all(isinstance(v, dict) and "$ref" in v for v in old + new):
                    left, right = ({v["$ref"]: v for v in branch} for branch in (old, new))
                    if len(left) == len(old) and len(right) == len(new):
                        yield from self._mapping(path, left, right, names=True)
                        return
            if len(old) != len(new):
                yield self._change(path, old, new)
            else:
                for i, (a, b) in enumerate(zip(old, new, strict=True)):
                    yield from self.walk(a, b, (*path, str(i)))
        elif type(old) is not type(new) or old != new:
            yield self._change(path or ("schema",), old, new)
