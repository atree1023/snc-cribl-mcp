"""Read immutable snapshots without checking out code, loading credentials or contacting remotes."""

import hashlib
import json
import os
import re
import shutil
import subprocess  # ruff: ignore[suspicious-subprocess-import]  # Local Git plumbing using argument lists.
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import yaml

type Object = dict[str, Any]
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPO = ROOT.parent / "cribl-openapi-spec"


def git(repo: Path, *args: str) -> bytes:
    """Run a read-only Git plumbing command, including in clones with missing objects."""
    binary = shutil.which("git")
    if not binary:
        msg = "Git is required for revision comparisons. Use --files for local snapshots."
        raise ValueError(msg)
    process = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]  # Fixed commands, argv only.
        [binary, "-C", str(repo), *args],
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
        capture_output=True,
        check=False,
    )
    if process.returncode:
        detail = process.stderr.decode(errors="replace").strip()
        msg = f"Git could not read {repo} ({args[0]}). Check the clone, revisions and spec path. {detail}"
        raise ValueError(msg)
    return process.stdout


def spec_path(name: str) -> str:
    """Restrict Git lookups to spec filenames, without pathspec or revision syntax."""
    name = name.removeprefix("specs/")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
        msg = f"Expected a filename under specs/, got {name!r}"
        raise ValueError(msg)
    return "specs/" + (name if name.endswith((".yaml", ".yml", ".json")) else f"{name}.yml")


def revision(repo: Path, ref: str) -> str:
    """Resolve symbolic refs once so a moving branch cannot mix snapshots."""
    return git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def _commits(repo: Path, path: str, head: str, count: int) -> list[str]:
    log = git(repo, "log", "--diff-filter=ACMRT", "--format=%H %cs %s", f"-{count}", head, "--", path)
    lines = log.decode(errors="replace").splitlines()
    if not lines:
        msg = f"No history for {path} at {head}."
        raise ValueError(msg)
    return lines


def history(repo: Path, path: str, head: str, count: int) -> list[str]:
    """Include the product build because Cribl often publishes several commits per release."""
    rows = []
    for line in _commits(repo, path, head, count):
        commit, date, subject = line.split(" ", 2)
        snapshot = from_git(repo, path, commit)
        rows.append(f"{commit}  {date}  {snapshot.version_hint()}  {subject}")
    return rows


def previous(repo: Path, path: str, head: str) -> str:
    """Find the preceding revision of a file, even if HEAD touches unrelated files."""
    entries = _commits(repo, path, head, 2)
    if len(entries) == 1:
        msg = f"No previous revision of {path} in this clone. Provide --base or two local --files."
        raise ValueError(msg)
    return entries[1].split()[0]


def _unique(pairs: list[tuple[str, Any]]) -> Object:
    result: Object = {}
    for key, value in pairs:
        name = str(key)
        if name in result:
            msg = f"Duplicate mapping key {name!r}"
            raise ValueError(msg)
        result[name] = value
    return result


# Cribl uses unquoted '=' and OpenAPI uses JSON-style scalars. Preserve keys like
# 'on' and 'off' and keep dates as strings. Never mutate the shared PyYAML resolver.
class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    yaml_implicit_resolvers: ClassVar[Object] = {
        key: [(tag, pattern) for tag, pattern in rules if not tag.endswith((":bool", ":timestamp", ":value"))]
        for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> Object:  # ruff: ignore[boolean-annotated-positional-parameter,boolean-positional-parameter-default]
        """Reject duplicates rather than silently losing an operation or field."""
        return _unique(self.construct_pairs(node, deep=deep))


_Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.IGNORECASE), list("tTfF"))


@dataclass(slots=True)
class Snapshot:
    """Track the exact input even when Cribl reuses an info.version between patches."""

    name: str
    data: bytes
    commit: str | None = None

    def version_hint(self) -> str:
        """Read the YAML info block alone when browsing multi-megabyte revision histories."""
        try:
            if self.data.lstrip().startswith(b"{"):
                doc = json.loads(self.data)
            elif stanza := re.search(rb"(?ms)^info:.*?(?=^\S|\Z)", self.data):
                doc = yaml.load(stanza[0], Loader=_Loader)  # ruff: ignore[unsafe-yaml-load]  # Safe loader.
            else:
                return "unknown"
            return str(doc.get("info", {}).get("version", "unknown"))
        except AttributeError, ValueError, yaml.YAMLError:
            return "unknown"

    def parse(self) -> Object:
        """Load an OpenAPI 3 document as safe YAML or JSON."""
        try:
            if self.data.lstrip().startswith(b"{"):
                doc = json.loads(self.data, object_pairs_hook=_unique)
            else:
                doc = yaml.load(self.data, Loader=_Loader)  # ruff: ignore[unsafe-yaml-load]  # Uses only safe constructors.
        except (ValueError, yaml.YAMLError) as exc:
            msg = f"Cannot parse {self.name}: {exc}"
            raise ValueError(msg) from exc
        if (
            not isinstance(doc, dict)
            or not str(doc.get("openapi", "")).startswith("3.")
            or not isinstance(doc.get("paths"), dict)
        ):
            msg = f"{self.name} must be an OpenAPI 3 document with a paths mapping."
            raise ValueError(msg)
        return doc

    def metadata(self, doc: Object) -> Object:
        """Return provenance without embedding the source document in the report."""
        return {
            "file": self.name,
            "commit": self.commit,
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "version": str(doc.get("info", {}).get("version", "unknown")),
            "openapi": doc["openapi"],
        }


def from_git(repo: Path, path: str, commit: str) -> Snapshot:
    """Read a blob by commit ID without checkout filters or text conversions."""
    return Snapshot(path, git(repo, "cat-file", "blob", f"{commit}:{path}"), commit)
