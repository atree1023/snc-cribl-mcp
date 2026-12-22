"""Tests for strict configuration-manifest parsing and path safety."""

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

import snc_cribl_mcp.models.config_manifest as manifest_module
from snc_cribl_mcp.models.config_manifest import delete_config_manifest, load_config_manifest, write_config_manifest


@pytest.fixture
def manifest_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Use an isolated safe root and configured-server catalog."""
    root = tmp_path / "manifests"
    root.mkdir()
    monkeypatch.setattr(manifest_module, "config_manifest_root", lambda: root)
    monkeypatch.setattr(manifest_module, "configured_server_names", lambda: ("golden.oak", "golden.oak.new"))
    return root


def _write_manifest(root: Path, content: str, *, name: str = "wave.yaml") -> Path:
    path = root / name
    path.write_text(content, encoding="utf-8")
    return path


def test_load_manifest_normalizes_and_hashes_stable_intent(manifest_root: Path) -> None:
    """Equivalent YAML formatting should produce one canonical manifest digest."""
    first = _write_manifest(
        manifest_root,
        """
schema: 1
wave: 6
source: {server: golden.oak, product: edge}
content:
  - group: default
    kind: sources
    items: [source-b, source-a]
targets: [golden.oak.new]
options: {overwrite: true, concurrency: 4}
""".strip(),
    )
    loaded = load_config_manifest(first.name)
    second = _write_manifest(
        manifest_root,
        """
targets:
  - golden.oak.new
content:
  - items: [source-a, source-b]
    kind: sources
    group: default
source:
  product: edge
  server: golden.oak
wave: 6
schema: 1
options:
  concurrency: 4
  overwrite: true
""".strip(),
        name="equivalent.yml",
    )
    equivalent = load_config_manifest(second.name)

    assert loaded.relative_path == "wave.yaml"
    assert loaded.manifest.options.concurrency == 4
    assert loaded.manifest_sha256 == equivalent.manifest_sha256
    assert loaded.file_sha256 != equivalent.file_sha256


@pytest.mark.parametrize(
    ("content", "match"),
    [
        (
            """
schema: 1
schema: 1
wave: test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
""",
            "Duplicate YAML mapping key",
        ),
        (
            """
schema: 1
wave: test
source: &source {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
copy: *source
""",
            "aliases are not allowed",
        ),
    ],
)
def test_loader_rejects_duplicate_keys_and_aliases(manifest_root: Path, content: str, match: str) -> None:
    """YAML features that can hide or overwrite intent must be rejected."""
    path = _write_manifest(manifest_root, content.strip())
    with pytest.raises(ValueError, match=match):
        load_config_manifest(path.name)


def test_loader_rejects_path_escape_unknown_fields_and_servers(manifest_root: Path, tmp_path: Path) -> None:
    """Only strict manifests under the configured root may be loaded."""
    outside = tmp_path / "outside.yaml"
    outside.write_text("schema: 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="within configured root"):
        load_config_manifest(str(outside))

    invalid = _write_manifest(
        manifest_root,
        """
schema: 1
wave: test
source: {server: golden.oak, product: stream}
content:
  - group: default
    kind: pipelines
    items: [main]
targets: [unknown, unknown]
inline_secret: forbidden
""".strip(),
    )
    with pytest.raises(ValidationError):
        load_config_manifest(invalid.name)


def test_manifest_rejects_source_target_overlap_and_duplicate_sections(manifest_root: Path) -> None:
    """Ambiguous server and content fan-out must fail before API calls."""
    path = _write_manifest(
        manifest_root,
        """
schema: 1
wave: test
source: {server: golden.oak, product: edge}
content:
  - {group: default, kind: sources, items: [one]}
  - {group: default, kind: sources, items: [two]}
targets: [golden.oak]
""".strip(),
    )
    with pytest.raises(ValidationError):
        load_config_manifest(path.name)


def test_write_manifest_validates_paths_and_requires_explicit_overwrite(manifest_root: Path) -> None:
    """Sandboxed authors should get schema validation before a safely rooted write."""
    content = """
schema: 1
wave: write-test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: destinations, items: [out]}]
targets: [golden.oak.new]
options: {concurrency: 2}
""".strip()

    loaded, status = write_config_manifest("nested/wave", content)
    assert status == "created"
    assert loaded.relative_path == "nested/wave.yaml"
    assert loaded.path.read_text(encoding="utf-8") == content
    assert write_config_manifest("nested/wave.yaml", content)[1] == "unchanged"

    changed = content.replace("write-test", "changed")
    with pytest.raises(FileExistsError, match="overwrite=true"):
        write_config_manifest("nested/wave.yaml", changed)
    replaced, status = write_config_manifest("nested/wave.yaml", changed, overwrite=True)
    assert status == "updated"
    assert replaced.manifest.wave == "changed"

    with pytest.raises(ValueError, match="within configured root"):
        write_config_manifest("../escape.yaml", content)
    with pytest.raises(ValidationError):
        write_config_manifest("invalid.yaml", "schema: 1\n")
    assert not (manifest_root / "invalid.yaml").exists()


def test_delete_manifest_is_rooted_and_can_guard_the_file_digest(manifest_root: Path) -> None:
    """Cleanup should refuse stale or out-of-root targets before deleting a manifest."""
    content = """
schema: 1
wave: cleanup
source: {server: golden.oak, product: edge}
content: [{group: default, kind: destinations, items: [out]}]
targets: [golden.oak.new]
""".strip()
    loaded, _status = write_config_manifest("cleanup.yaml", content)

    with pytest.raises(ValueError, match="changed after inspection"):
        delete_config_manifest("cleanup.yaml", expected_file_sha256="stale")
    assert loaded.path.exists()

    deleted = delete_config_manifest("cleanup.yaml", expected_file_sha256=loaded.file_sha256)
    assert deleted.relative_path == "cleanup.yaml"
    assert not loaded.path.exists()


@pytest.mark.parametrize(
    ("content", "match"),
    [
        (
            """
schema: 1
wave: dup-items
source: {server: golden.oak, product: stream}
content:
  - group: default
    kind: pipelines
    items: [item-b, item-a, " item-b ", item-a]
targets: [golden.oak.new]
""",
            r"items contains duplicate values: item-a, item-b\.",
        ),
        (
            """
schema: 1
wave: dup-targets
source: {server: golden.oak, product: stream}
content: [{group: default, kind: pipelines, items: [one]}]
targets: [golden.oak.new, " golden.oak.new "]
""",
            r"targets contains duplicate values: golden\.oak\.new\.",
        ),
        (
            """
schema: 1
wave: dup-mappings
source: {server: golden.oak, product: edge}
fleet_mappings: [map-b, map-a, map-b, map-a]
targets: [golden.oak.new]
""",
            r"fleet_mappings contains duplicate values: map-a, map-b\.",
        ),
        (
            """
schema: 1
wave: dup-sections
source: {server: golden.oak, product: stream}
content:
  - {group: default, kind: sources, items: [one]}
  - {group: alpha, kind: pipelines, items: [p1]}
  - {group: default, kind: sources, items: [two]}
  - {group: alpha, kind: pipelines, items: [p2]}
targets: [golden.oak.new]
""",
            r"Manifest contains duplicate group/kind sections: alpha/pipelines, default/sources\.",
        ),
    ],
)
def test_manifest_rejects_duplicate_items_targets_fleet_mappings_and_sections(
    manifest_root: Path,
    content: str,
    match: str,
) -> None:
    """Duplicate string lists and group/kind sections must report sorted duplicates."""
    path = _write_manifest(manifest_root, content.strip())
    with pytest.raises(ValidationError, match=match):
        load_config_manifest(path.name)


@pytest.mark.parametrize(
    ("content", "match"),
    [
        (
            """
schema: 1
wave: &wave_name test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [*wave_name]}]
targets: [golden.oak.new]
""",
            "aliases are not allowed",
        ),
        (
            """
schema: 1
wave: test
source: &src {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
extra: *src
""",
            "aliases are not allowed",
        ),
        (
            """
schema: 1
wave: test
source: {server: golden.oak, product: edge}
content:
  - group: default
    kind: sources
    items: &shared_items [one]
  - group: default
    kind: destinations
    items: *shared_items
targets: [golden.oak.new]
""",
            "aliases are not allowed",
        ),
        (
            """
schema: 1
wave: test
defaults: &empty_map {}
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
options:
  <<: *empty_map
  overwrite: true
""",
            "Invalid YAML manifest",
        ),
        (
            """
schema: 1
wave: test
defaults: &base_opts {overwrite: true}
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
options:
  <<: *base_opts
  concurrency: 2
""",
            "Invalid YAML manifest",
        ),
        (
            """
schema: 1
wave: test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
loop: &self_map
  nested: *self_map
""",
            "aliases are not allowed",
        ),
        (
            """
schema: 1
wave: test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
loop: &self_seq
  - *self_seq
""",
            "aliases are not allowed",
        ),
    ],
)
def test_loader_rejects_all_yaml_alias_and_merge_forms(
    manifest_root: Path,
    content: str,
    match: str,
) -> None:
    """Scalar, mapping, sequence, merge-key, and recursive aliases must be rejected."""
    path = _write_manifest(manifest_root, content.strip())
    with pytest.raises(ValueError, match=match):
        load_config_manifest(path.name)


def test_loader_allows_unused_yaml_anchors(manifest_root: Path) -> None:
    """Unused YAML anchors without alias references should continue to load normally."""
    plain = _write_manifest(
        manifest_root,
        """
schema: 1
wave: anchor-test
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
""".strip(),
        name="plain.yaml",
    )
    anchored = _write_manifest(
        manifest_root,
        """
schema: 1
wave: &wave_anchor anchor-test
source: &source_anchor {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: &items_anchor [one]}]
targets: [golden.oak.new]
""".strip(),
        name="anchored.yaml",
    )
    plain_loaded = load_config_manifest(plain.name)
    anchored_loaded = load_config_manifest(anchored.name)
    assert anchored_loaded.manifest_sha256 == plain_loaded.manifest_sha256


def test_safeloader_fallback_enforces_unique_keys_and_no_aliases(
    manifest_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pure-Python SafeLoader fallback must match CSafeLoader safety guarantees."""
    if hasattr(yaml, "CSafeLoader"):
        assert issubclass(manifest_module._UniqueKeyLoader, yaml.CSafeLoader)

    class _FallbackUniqueKeyLoader(manifest_module._NoAliasLoaderMixin, yaml.SafeLoader):
        """Pure-Python SafeLoader fallback matching _UniqueKeyLoader."""

    _FallbackUniqueKeyLoader.add_constructor(
        yaml.SafeLoader.DEFAULT_MAPPING_TAG,
        manifest_module._construct_unique_mapping,
    )
    monkeypatch.setattr(manifest_module, "_UniqueKeyLoader", _FallbackUniqueKeyLoader)

    valid = _write_manifest(
        manifest_root,
        """
schema: 1
wave: &unused fallback
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
""".strip(),
        name="valid.yaml",
    )
    loaded = load_config_manifest(valid.name)
    assert loaded.manifest.wave == "fallback"

    dup_key = _write_manifest(
        manifest_root,
        """
schema: 1
schema: 1
wave: dup
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
""".strip(),
        name="dup_key.yaml",
    )
    with pytest.raises(ValueError, match="Duplicate YAML mapping key"):
        load_config_manifest(dup_key.name)

    aliased = _write_manifest(
        manifest_root,
        """
schema: 1
wave: &w fallback
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [*w]}]
targets: [golden.oak.new]
""".strip(),
        name="aliased.yaml",
    )
    with pytest.raises(ValueError, match="aliases are not allowed"):
        load_config_manifest(aliased.name)

    merge_empty = _write_manifest(
        manifest_root,
        """
schema: 1
wave: fallback
defaults: &empty {}
source: {server: golden.oak, product: edge}
content: [{group: default, kind: sources, items: [one]}]
targets: [golden.oak.new]
options:
  <<: *empty
  overwrite: true
""".strip(),
        name="merge_empty.yaml",
    )
    with pytest.raises(ValueError, match="Invalid YAML manifest"):
        load_config_manifest(merge_empty.name)


@pytest.mark.parametrize(
    "payload",
    [
        "a: " + "[" * 600 + "]" * 600,
        "a: " + "{k: " * 600 + "1" + "}" * 600,
        "a: " + "[" * 20 + "]" * 20,
    ],
    ids=["nested-sequences-600", "nested-mappings-600", "empty-nested-containers-21"],
)
def test_loader_rejects_deeply_nested_yaml_during_streaming(manifest_root: Path, payload: str) -> None:
    """Deeply nested YAML must raise ValueError before recursive yaml.load can hit RecursionError."""
    with pytest.raises(ValueError, match="maximum depth"):
        write_config_manifest("deep.yaml", payload)
    assert not (manifest_root / "deep.yaml").exists()

    path = _write_manifest(manifest_root, payload, name="deep_load.yaml")
    with pytest.raises(ValueError, match="maximum depth"):
        load_config_manifest(path.name)


def test_loader_rejects_malformed_unclosed_brackets(manifest_root: Path) -> None:
    """Malformed YAML with unclosed brackets must still map to an Invalid YAML manifest ValueError."""
    path = _write_manifest(manifest_root, "a: [[[", name="unclosed.yaml")
    with pytest.raises(ValueError, match="Invalid YAML manifest"):
        load_config_manifest(path.name)


def test_safeloader_fallback_rejects_deeply_nested_yaml(
    manifest_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pure-Python SafeLoader fallback must also reject deeply nested YAML cleanly."""

    class _FallbackUniqueKeyLoader(manifest_module._NoAliasLoaderMixin, yaml.SafeLoader):
        """Pure-Python SafeLoader fallback matching _UniqueKeyLoader."""

    _FallbackUniqueKeyLoader.add_constructor(
        yaml.SafeLoader.DEFAULT_MAPPING_TAG,
        manifest_module._construct_unique_mapping,
    )
    monkeypatch.setattr(manifest_module, "_UniqueKeyLoader", _FallbackUniqueKeyLoader)

    for payload in (
        "a: " + "[" * 600 + "]" * 600,
        "a: " + "{k: " * 600 + "1" + "}" * 600,
    ):
        with pytest.raises(ValueError, match="maximum depth"):
            write_config_manifest("fallback_deep.yaml", payload)
    assert not (manifest_root / "fallback_deep.yaml").exists()


def test_parse_manifest_bytes_converts_unexpected_recursion_error(
    manifest_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defense-in-depth: any RecursionError during YAML loading becomes a clean ValueError."""

    def _raise_recursion_error(*_args: object, **_kwargs: object) -> object:
        msg = "simulated parser recursion"
        raise RecursionError(msg)

    monkeypatch.setattr(manifest_module.yaml, "load", _raise_recursion_error)
    path = _write_manifest(manifest_root, "schema: 1\n", name="recursion.yaml")
    with pytest.raises(ValueError, match="maximum depth"):
        load_config_manifest(path.name)
