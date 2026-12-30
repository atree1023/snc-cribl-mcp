"""Index operations and their transitive component dependencies without expanding schemas."""

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import unquote

from .inputs import Object, Snapshot
from .schemas import conjoin

METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
ERROR_STATUS = re.compile(r"[45](?:\d\d|XX)")
# These mappings contain arbitrary user-defined names, including actual fields
# named "description", "example", "type" or even "properties".
NAME_MAPS = frozenset(
    {
        "properties",
        "patternProperties",
        "dependentSchemas",
        "dependentRequired",
        "$defs",
        "content",
        "responses",
        "headers",
        "parameters",
        "encoding",
        "links",
        "callbacks",
        "mapping",
        "variables",
        "scopes",
    }
)


def escape(part: str) -> str:
    """Encode a single JSON pointer segment."""
    return part.replace("~", "~0").replace("/", "~1")


def owner(pointer: str) -> str:
    """Return the named component containing a decoded local reference."""
    return "/".join(pointer.split("/", 4)[:4])


def _object(value: object, name: str) -> Object:
    if not isinstance(value, dict):
        msg = f"Expected an object at {name}"
        raise TypeError(msg)
    return value


def _pointer(value: object, tokens: list[str]) -> object:
    """Follow a decoded JSON pointer, including array indices and escaped property names."""
    for token in tokens:
        if re.search(r"~(?![01])", token):
            return None
        if isinstance(value, dict):
            value = value.get(token.replace("~1", "/").replace("~0", "~"))
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
            try:
                value = value[int(token)]
            except ValueError, IndexError:
                return None
        else:
            return None
    return value


def _follow(doc: Object, obj: Object) -> Object:
    """Resolve a local parameter or path-item reference for its identity."""
    seen: set[str] = set()
    while "$ref" in obj:
        ref = unquote(obj["$ref"])
        if ref in seen or not ref.startswith("#/"):
            msg = f"Unsupported external or recursive path/parameter reference {ref!r}"
            raise ValueError(msg)
        seen.add(ref)
        value = _object(_pointer(doc, ref[2:].split("/")), ref)
        obj = {**value, **{k: v for k, v in obj.items() if k != "$ref"}}
    return obj


def _parameters(doc: Object, owner: Object) -> Object:
    params: Object = {}
    raw = owner.get("parameters", [])
    if not isinstance(raw, list):
        msg = "Expected parameters to be an array"
        raise TypeError(msg)
    for param in raw:
        definition = _follow(doc, _object(param, "parameter"))
        key = f"{definition['in']}:{definition['name']}"
        if key in params:
            msg = f"Duplicate parameter {key}"
            raise ValueError(msg)
        params[key] = param
    return params


def _operations(doc: Object) -> Iterator[tuple[str, Object]]:
    defaults = {key: doc[key] for key in ("security", "servers") if key in doc}
    defaults.update({k: v for k, v in doc.items() if k.startswith("x-")})
    for path, value in doc["paths"].items():
        if path.startswith("x-"):
            continue
        if not path.startswith("/"):
            msg = f"Invalid OpenAPI path {path!r}"
            raise ValueError(msg)
        item = _follow(doc, _object(value, path))
        common = _parameters(doc, item)
        inherited = {**defaults, **{k: v for k, v in item.items() if k == "servers" or k.startswith("x-")}}
        for method in sorted(METHODS.intersection(item)):
            name = f"{method.upper()} {path}"
            operation = _object(item[method], name)
            if not _object(operation.get("responses"), f"{name} responses"):
                msg = f"Empty responses for {name}"
                raise ValueError(msg)
            parameters = {**common, **_parameters(doc, operation)}
            yield name, {**inherited, **operation, "parameters": parameters}


def _reference_objects(node: object, *, names: bool = False) -> Iterator[Object]:
    """Visit potential references while skipping literal payloads and named maps."""
    if isinstance(node, list):
        for value in node:
            yield from _reference_objects(value)
    elif isinstance(node, dict):
        if not names and ("$ref" in node or "discriminator" in node):
            yield node
        for key, value in node.items():
            # A $defs entry is only active via its own pointer, never via its parent.
            if names or key not in {"examples", "example", "default", "const", "enum", "$defs"}:
                yield from _reference_objects(value, names=not names and key in NAME_MAPS)


def _references(node: object, *, names: bool = False) -> Iterator[str]:
    for obj in _reference_objects(node, names=names):
        if isinstance(obj.get("$ref"), str):
            yield obj["$ref"]
        discriminator = obj.get("discriminator")
        if isinstance(discriminator, dict):
            for target in discriminator.get("mapping", {}).values():
                yield target if "/" in target else f"#/components/schemas/{escape(target)}"


def _schema_pointer(pointer: str) -> bool:
    return pointer.startswith("#/components/schemas/") or "schema" in pointer.split("/")[4:]


def _normalize_30_references(subject: object) -> None:
    """In 3.0 a schema reference replaces its wrapper, even when both versions use the same ref."""
    for obj in _reference_objects(subject):
        if len(obj) > 1 and isinstance(ref := obj.get("$ref"), str) and _schema_pointer(unquote(ref)):
            obj.clear()
            obj["$ref"] = ref


def _roots(op: Object) -> Iterator[tuple[str, set[str]]]:
    yield "request", {*_references(op.get("parameters"), names=True), *_references(op.get("requestBody"))}
    responses: dict[str, set[str]] = defaultdict(set)
    for code, response in op["responses"].items():
        role = "error" if ERROR_STATUS.fullmatch(code) else "response"
        responses[role].update(_references(response))
    yield from responses.items()
    yield (
        "other",
        {
            *(f"#/components/securitySchemes/{escape(name)}" for entry in op.get("security", []) for name in entry),
            *_references(op.get("callbacks"), names=True),
        },
    )


@dataclass(slots=True)
class Contract:
    """Index a single release. Keep one copy of each component, even for cycles."""

    metadata: Object
    operations: dict[str, Object]
    components: Object
    uses: dict[str, dict[str, set[str]]] = field(default_factory=lambda: defaultdict(dict))
    warnings: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, snapshot: Snapshot) -> Contract:
        """Build effective operations and an inverse reference index."""
        doc = snapshot.parse()
        components = {
            f"#/components/{escape(kind)}/{escape(name)}": obj
            for kind, group in _object(doc.get("components", {}), "components").items()
            if not kind.startswith("x-")
            for name, obj in _object(group, kind).items()
        }
        result = cls(snapshot.metadata(doc), dict(_operations(doc)), components)
        if str(doc["openapi"]).startswith("3.0."):
            for pointer, component in components.items():
                if not pointer.startswith("#/components/examples/"):
                    _normalize_30_references(component)
            for operation in result.operations.values():
                _normalize_30_references(operation)
        if b"Max expansion depth reached at" in snapshot.data or b"Error resolving " in snapshot.data:
            result.warnings.add(
                "Expanded spec contains resolver placeholders. Compare the original source specs for full detail."
            )
        if doc.get("webhooks"):
            result.warnings.add("Top-level webhooks are outside this comparison.")
        result._index()
        return result

    def target(self, pointer: str) -> object:
        """Resolve a decoded pointer without interpreting percent escapes a second time."""
        if pointer in self.components:
            return self.components[pointer]
        return _pointer(self.components.get(owner(pointer)), pointer.split("/")[4:])

    def definition(self, obj: object) -> object:
        """Follow local aliases, leaving nested references for the field walker."""
        seen: set[str] = set()
        layers: list[tuple[bool, Object]] = []
        while isinstance(obj, dict) and isinstance(ref := obj.get("$ref"), str):
            pointer = unquote(ref)
            if pointer in seen:
                return None
            seen.add(pointer)
            if len(obj) > 1:
                layers.append((_schema_pointer(pointer), {key: value for key, value in obj.items() if key != "$ref"}))
            obj = self.target(pointer)
        for schema, siblings in reversed(layers):
            if obj is True:
                obj = {}
            if isinstance(obj, dict):
                obj = conjoin(obj, siblings) if schema else {**obj, **siblings}
        return obj

    def _targets(self, references: Iterable[str]) -> set[str]:
        """Validate each complete pointer and keep independently referenced subtrees distinct."""
        targets: set[str] = set()
        for ref in references:
            pointer = unquote(ref)
            if self.target(pointer) is None or pointer.startswith("#/components/examples/"):
                self.warnings.add(f"Unresolved or external reference {ref!r}. No external documents were fetched.")
            else:
                targets.add(pointer)
        return targets

    def _index(self) -> None:
        edges = {
            key: self._targets(_references(obj))
            for key, obj in self.components.items()
            if not key.startswith("#/components/examples/")
        }
        for operation, obj in self.operations.items():
            for role, references in _roots(obj):
                pending = self._targets(references)
                visited: set[str] = set()
                while pending:
                    key = pending.pop()
                    visited.add(key)
                    self.uses[key].setdefault(operation, set()).add(role)
                    if key not in edges:
                        edges[key] = self._targets(_references(self.target(key)))
                    pending.update(edges[key] - visited)
