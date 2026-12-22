"""Strict models and safe loading for multi-leader configuration manifests."""

import hashlib
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from yaml.events import MappingEndEvent, MappingStartEvent, SequenceEndEvent, SequenceStartEvent
from yaml.nodes import MappingNode, Node

from ..config import config_manifest_root, configured_server_names
from .edge_fleet import EdgeFleet, ordered_fleets
from .json_types import canonical_json_digest

type ManifestContentKind = Literal[
    "breakers",
    "destinations",
    "lookups",
    "pipelines",
    "routes",
    "sources",
    "variables",
]
type ManifestProduct = Literal["edge", "stream"]
type DriftPolicy = Literal["abort", "skip"]

_MAX_MANIFEST_BYTES = 1_048_576
_MAX_YAML_DEPTH = 20
_MAX_TARGETS = 100
_MAX_ITEMS = 10_000


if TYPE_CHECKING:
    from yaml import SafeLoader as _BaseYamlLoader
else:
    _BaseYamlLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class _NoAliasLoaderMixin:
    """Mixin that rejects YAML aliases before constructing repeated or recursive nodes."""

    constructed_objects: dict[Node, object]
    recursive_objects: dict[Node, object]

    def construct_object(
        self,
        node: Node,
        deep: bool = False,  # ruff: ignore[boolean-annotated-positional-parameter, boolean-positional-parameter-default] - PyYAML callback signature
    ) -> object:
        """Reject YAML aliases before constructing repeated or recursive nodes."""
        if node in self.constructed_objects or node in self.recursive_objects:
            msg = "YAML aliases are not allowed in configuration manifests."
            raise ValueError(msg)
        return cast("yaml.SafeLoader", super()).construct_object(node, deep=deep)


class _UniqueKeyLoader(_NoAliasLoaderMixin, _BaseYamlLoader):
    """Safe YAML loader that refuses duplicate mapping keys and YAML aliases."""


def _construct_unique_mapping(
    loader: _NoAliasLoaderMixin,
    node: MappingNode,
    deep: bool = False,  # ruff: ignore[boolean-annotated-positional-parameter, boolean-positional-parameter-default] - PyYAML callback signature
) -> dict[object, object]:
    """Construct a mapping while rejecting keys that would otherwise be overwritten."""
    result: dict[object, object] = {}
    node_values = cast("list[tuple[Node, Node]]", node.value)
    for key_node, value_node in node_values:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            msg = f"Duplicate YAML mapping key '{key}'."
            raise ValueError(msg)
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueKeyLoader.add_constructor(
    _BaseYamlLoader.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _yaml_depth(value: object, *, depth: int = 0) -> int:
    """Return the maximum container depth of a parsed YAML value."""
    if depth > _MAX_YAML_DEPTH:
        return depth
    if isinstance(value, dict):
        mapping = cast("dict[object, object]", value)
        return max((_yaml_depth(item, depth=depth + 1) for item in mapping.values()), default=depth)
    if isinstance(value, list):
        sequence = cast("list[object]", value)
        return max((_yaml_depth(item, depth=depth + 1) for item in sequence), default=depth)
    return depth


def _non_empty(value: str) -> str:
    """Normalize a required non-empty string."""
    normalized = value.strip()
    if not normalized:
        msg = "Value must not be blank."
        raise ValueError(msg)
    return normalized


def _unique_strings(values: list[str], *, field_name: str) -> list[str]:
    """Normalize and require unique non-empty strings."""
    normalized = [_non_empty(value) for value in values]
    counts = Counter(normalized)
    duplicates = sorted(value for value, count in counts.items() if count > 1)
    if duplicates:
        msg = f"{field_name} contains duplicate values: {', '.join(duplicates)}."
        raise ValueError(msg)
    return normalized


class ManifestSource(BaseModel):
    """Source leader and product for one manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server: str
    product: ManifestProduct

    @field_validator("server")
    @classmethod
    def _validate_server(cls, value: str) -> str:
        return _non_empty(value)


class ManifestContent(BaseModel):
    """Explicit resource items to replicate within one same-named group."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    group: str
    kind: ManifestContentKind
    items: list[str] = Field(min_length=1)

    @field_validator("group")
    @classmethod
    def _validate_group(cls, value: str) -> str:
        return _non_empty(value)

    @field_validator("items")
    @classmethod
    def _validate_items(cls, value: list[str]) -> list[str]:
        return _unique_strings(value, field_name="items")


class ManifestOptions(BaseModel):
    """Bounded execution options for a configuration manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    overwrite: bool = True
    append_routes: bool = False
    concurrency: int = Field(default=5, ge=1, le=10)
    on_drift: DriftPolicy = "skip"


class ConfigManifest(BaseModel):
    """Versioned manifest for replicating explicit items to configured leaders."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_: Literal[1] = Field(alias="schema")
    wave: str | int
    source: ManifestSource
    content: list[ManifestContent] = Field(default_factory=list[ManifestContent])
    fleets: list[EdgeFleet] = Field(default_factory=list[EdgeFleet])
    fleet_mappings: list[str] = Field(default_factory=list)
    targets: list[str] = Field(min_length=1, max_length=_MAX_TARGETS)
    options: ManifestOptions = Field(default_factory=ManifestOptions)

    @field_validator("wave")
    @classmethod
    def _validate_wave(cls, value: str | int) -> str | int:
        if isinstance(value, str):
            return _non_empty(value)
        return value

    @field_validator("fleet_mappings")
    @classmethod
    def _validate_mapping_ids(cls, value: list[str]) -> list[str]:
        return _unique_strings(value, field_name="fleet_mappings")

    @field_validator("targets")
    @classmethod
    def _validate_targets(cls, value: list[str]) -> list[str]:
        return _unique_strings(value, field_name="targets")

    @model_validator(mode="after")
    def _validate_manifest(self) -> Self:
        if not self.content and not self.fleets and not self.fleet_mappings:
            msg = "Manifest requires content, fleets, or fleet_mappings."
            raise ValueError(msg)
        if (self.fleets or self.fleet_mappings) and self.source.product != "edge":
            msg = "fleets and fleet_mappings require source.product=edge."
            raise ValueError(msg)
        ordered_fleets(self.fleets)
        if self.source.server in self.targets:
            msg = "source.server must not also appear in targets."
            raise ValueError(msg)
        configured = set(configured_server_names())
        unknown = sorted(({self.source.server} | set(self.targets)) - configured)
        if unknown:
            msg = f"Manifest references unconfigured servers: {', '.join(unknown)}."
            raise ValueError(msg)
        content_counts = Counter((entry.group, entry.kind) for entry in self.content)
        duplicates = sorted(f"{group}/{kind}" for (group, kind), count in content_counts.items() if count > 1)
        if duplicates:
            msg = f"Manifest contains duplicate group/kind sections: {', '.join(duplicates)}."
            raise ValueError(msg)
        item_count = self.item_count
        if item_count > _MAX_ITEMS:
            msg = f"Manifest contains {item_count} items; the maximum is {_MAX_ITEMS}."
            raise ValueError(msg)
        if self.options.append_routes and any(entry.kind != "routes" for entry in self.content):
            # The option still only affects route entries; this warning-worthy shape is legal.
            return self
        return self

    @property
    def item_count(self) -> int:
        """Count fleet declarations, ordinary config objects, and mapping rulesets."""
        return sum(len(entry.items) for entry in self.content) + len(self.fleets) + len(self.fleet_mappings)

    @property
    def deployment_groups(self) -> list[str]:
        """All fleet/group selectors affected by this manifest."""
        return sorted({entry.group for entry in self.content} | {fleet.id for fleet in self.fleets})

    def canonical_payload(self) -> dict[str, Any]:
        """Return a stable manifest intent payload independent of YAML formatting."""
        payload = self.model_dump(by_alias=True, mode="json")
        # Keep existing schema-1 intent digests stable when extensions are absent.
        for key in ("fleets", "fleet_mappings"):
            if not payload[key]:
                payload.pop(key)
        if self.fleets:
            payload["fleets"] = [fleet.model_dump(by_alias=True, exclude_none=True) for fleet in ordered_fleets(self.fleets)]
        if self.fleet_mappings:
            payload["fleet_mappings"] = sorted(self.fleet_mappings)
        payload["targets"] = sorted(self.targets)
        payload["content"] = sorted(
            (
                {
                    "group": entry.group,
                    "kind": entry.kind,
                    "items": sorted(entry.items),
                }
                for entry in self.content
            ),
            key=lambda item: (str(item["group"]), str(item["kind"])),
        )
        return payload


class LoadedConfigManifest(BaseModel):
    """Validated manifest plus stable file and intent metadata."""

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    manifest: ConfigManifest
    path: Path
    relative_path: str
    file_sha256: str
    manifest_sha256: str


def _resolve_manifest_path(manifest_path: str) -> tuple[Path, str]:
    """Resolve a manifest path beneath the configured root without following escapes."""
    requested = Path(_non_empty(manifest_path)).expanduser()
    root = config_manifest_root()
    candidate = (requested if requested.is_absolute() else root / requested).resolve()
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        msg = f"Manifest path must be within configured root '{root}'."
        raise ValueError(msg) from exc
    if candidate.suffix.casefold() not in {".yaml", ".yml"}:
        msg = "Manifest path must end in .yaml or .yml."
        raise ValueError(msg)
    if not candidate.is_file():
        msg = f"Manifest file '{relative}' does not exist."
        raise ValueError(msg)
    return candidate, relative.as_posix()


def _check_yaml_stream_depth(text: str) -> None:
    """Reject overly nested YAML during iterative event streaming before recursive loading."""
    depth = 0
    for event in cast("Iterable[object]", yaml.parse(text, Loader=_UniqueKeyLoader)):
        if isinstance(event, MappingStartEvent | SequenceStartEvent):
            depth += 1
            if depth > _MAX_YAML_DEPTH:
                msg = f"Manifest nesting exceeds the maximum depth of {_MAX_YAML_DEPTH}."
                raise ValueError(msg)
        elif isinstance(event, MappingEndEvent | SequenceEndEvent):
            depth -= 1


def _parse_manifest_bytes(raw: bytes) -> ConfigManifest:
    """Strictly parse and validate UTF-8 manifest bytes."""
    if len(raw) > _MAX_MANIFEST_BYTES:
        msg = f"Manifest exceeds the {_MAX_MANIFEST_BYTES}-byte limit."
        raise ValueError(msg)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = "Manifest must be UTF-8 encoded."
        raise ValueError(msg) from exc
    try:
        _check_yaml_stream_depth(text)
        parsed = cast("object", yaml.load(text, Loader=_UniqueKeyLoader))  # ruff: ignore[unsafe-yaml-load] - custom SafeLoader subclass
    except yaml.YAMLError as exc:
        msg = f"Invalid YAML manifest: {exc}."
        raise ValueError(msg) from exc
    except RecursionError as exc:
        msg = f"Manifest nesting exceeds the maximum depth of {_MAX_YAML_DEPTH}."
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "Manifest root must be a YAML mapping."
        raise TypeError(msg)
    parsed_mapping = cast("dict[object, object]", parsed)
    if _yaml_depth(parsed_mapping) > _MAX_YAML_DEPTH:
        msg = f"Manifest nesting exceeds the maximum depth of {_MAX_YAML_DEPTH}."
        raise ValueError(msg)
    return ConfigManifest.model_validate(parsed_mapping)


def _loaded_manifest(*, manifest: ConfigManifest, path: Path, relative_path: str, raw: bytes) -> LoadedConfigManifest:
    """Build stable file and intent metadata for a validated manifest."""
    return LoadedConfigManifest(
        manifest=manifest,
        path=path,
        relative_path=relative_path,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        manifest_sha256=canonical_json_digest(manifest.canonical_payload()),
    )


def load_config_manifest(manifest_path: str) -> LoadedConfigManifest:
    """Safely load and strictly validate one configuration manifest."""
    path, relative_path = _resolve_manifest_path(manifest_path)
    raw = path.read_bytes()
    manifest = _parse_manifest_bytes(raw)
    return _loaded_manifest(manifest=manifest, path=path, relative_path=relative_path, raw=raw)


def write_config_manifest(name: str, content: str, *, overwrite: bool = False) -> tuple[LoadedConfigManifest, str]:
    """Validate and persist one manifest beneath the configured safe root.

    Identical existing content is idempotent. Replacing different content requires
    an explicit ``overwrite=true`` request.
    """
    try:
        raw = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        msg = "Manifest content must be UTF-8 encodable."
        raise ValueError(msg) from exc
    manifest = _parse_manifest_bytes(raw)

    requested = Path(_non_empty(name)).expanduser()
    if not requested.suffix:
        requested = requested.with_suffix(".yaml")
    root = config_manifest_root()
    candidate = (requested if requested.is_absolute() else root / requested).resolve()
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        msg = f"Manifest path must be within configured root '{root}'."
        raise ValueError(msg) from exc
    if candidate.suffix.casefold() not in {".yaml", ".yml"}:
        msg = "Manifest name must end in .yaml or .yml."
        raise ValueError(msg)
    if candidate.exists() and not candidate.is_file():
        msg = f"Manifest path '{relative}' is not a regular file."
        raise ValueError(msg)

    status = "created"
    if candidate.is_file():
        if candidate.read_bytes() == raw:
            status = "unchanged"
        elif not overwrite:
            msg = f"Manifest '{relative}' already exists with different content; pass overwrite=true to replace it."
            raise FileExistsError(msg)
        else:
            status = "updated"
    if status != "unchanged":
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_bytes(raw)
    loaded = _loaded_manifest(
        manifest=manifest,
        path=candidate,
        relative_path=relative.as_posix(),
        raw=raw,
    )
    return loaded, status


def delete_config_manifest(manifest_path: str, *, expected_file_sha256: str | None = None) -> LoadedConfigManifest:
    """Delete one validated manifest beneath the configured safe root.

    When supplied, ``expected_file_sha256`` prevents deleting a file that changed
    since the caller last inspected it.
    """
    loaded = load_config_manifest(manifest_path)
    if expected_file_sha256 is not None and expected_file_sha256.strip() != loaded.file_sha256:
        msg = "The manifest file changed after inspection; reload it before deleting."
        raise ValueError(msg)
    loaded.path.unlink()
    return loaded


__all__ = [
    "ConfigManifest",
    "DriftPolicy",
    "LoadedConfigManifest",
    "ManifestContent",
    "ManifestContentKind",
    "ManifestOptions",
    "ManifestProduct",
    "ManifestSource",
    "delete_config_manifest",
    "load_config_manifest",
    "write_config_manifest",
]
