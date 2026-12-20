#!/usr/bin/env python3
"""AST entry-point reachability checker for ``src/snc_cribl_mcp/``.

Walks production source modules starting from the package console-script entry
point declared in ``pyproject.toml`` (``snc_cribl_mcp.server:main``) without
importing or scanning ``tests/``. Reports orphaned modules and unreachable
top-level functions, classes, and type aliases with their repo-relative paths,
line numbers, and fully qualified symbol names.
"""

from __future__ import annotations

import argparse
import ast
import sys
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

type FindingKind = Literal["module", "function", "class", "type_alias"]
type DefinitionKind = Literal["function", "class", "type_alias", "variable"]

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKAGE_NAME = "snc_cribl_mcp"
DEFAULT_ENTRY_POINT = "snc_cribl_mcp.server:main"

# Minimal explicit allowlist for intentional test-only hooks.
# Every entry MUST include an inline comment and a non-empty reason string.
TEST_HOOK_ALLOWLIST: dict[str, str] = {
    # Called by tests/unit/test_config.py and tests/unit/test_server.py to reset
    # functools.cache / lru_cache state between isolated unit tests.
    "snc_cribl_mcp.config.clear_config_cache": (
        "Intentional test-reset hook for clearing cached config.toml state in unit tests."
    ),
}

# Pre-existing unreachable modules and symbols recorded when the reachability
# gate was introduced. Removing dead code triggers a stale-baseline failure
# prompting removal from this set so dead code only shrinks over time.
LEGACY_DEAD_CODE_BASELINE: frozenset[str] = frozenset(
    {
        "snc_cribl_mcp.config._load_configs",
        "snc_cribl_mcp.models.collectors.AzureBlobCollectorConf",
        "snc_cribl_mcp.models.collectors.DatabaseCollectorConf",
        "snc_cribl_mcp.models.collectors.DiscoveryConfig",
        "snc_cribl_mcp.models.collectors.FilesystemCollectorConf",
        "snc_cribl_mcp.models.collectors.GenericCollectorConf",
        "snc_cribl_mcp.models.collectors.GoogleCloudStorageCollectorConf",
        "snc_cribl_mcp.models.collectors.HealthCheckCollectorConf",
        "snc_cribl_mcp.models.collectors.PaginationConfig",
        "snc_cribl_mcp.models.collectors.PathExtractor",
        "snc_cribl_mcp.models.collectors.RequestHeader",
        "snc_cribl_mcp.models.collectors.RequestParam",
        "snc_cribl_mcp.models.collectors.RestCollectorConf",
        "snc_cribl_mcp.models.collectors.RetryRules",
        "snc_cribl_mcp.models.collectors.S3CollectorConf",
        "snc_cribl_mcp.models.collectors.SavedJobCollection",
        "snc_cribl_mcp.models.collectors.SavedJobItem",
        "snc_cribl_mcp.models.collectors.ScheduleConfig",
        "snc_cribl_mcp.models.collectors.SchedulingConfig",
        "snc_cribl_mcp.models.collectors.ScriptCollectorConf",
        "snc_cribl_mcp.models.collectors.SplunkCollectorConf",
        "snc_cribl_mcp.models.collectors.StateTrackingConfig",
        "snc_cribl_mcp.models.collectors.get_collector_conf_class",
        "snc_cribl_mcp.models.collectors.parse_collector_conf",
        "snc_cribl_mcp.models.collectors.parse_saved_job",
        "snc_cribl_mcp.models.collectors.serialize_saved_job",
        "snc_cribl_mcp.models.pipeline_functions",
        "snc_cribl_mcp.operations.common.HasItemsCount",
        "snc_cribl_mcp.operations.config_manifest.ManifestOperation",
        "snc_cribl_mcp.operations.resource_actions.build_sdk_capability_matrix",
        "snc_cribl_mcp.operations.resource_actions.delete_resource",
        "snc_cribl_mcp.operations.resource_actions.deploy_group",
    },
)


@dataclass(frozen=True, slots=True)
class SymbolDefinition:
    """Top-level symbol definition discovered in a Python module."""

    name: str
    node: ast.AST
    lineno: int
    kind: DefinitionKind


@dataclass(frozen=True, slots=True)
class ImportBinding:
    """Resolved import binding targeting a module or a symbol within a module."""

    module: str
    symbol: str | None


@dataclass(frozen=True, slots=True)
class ModuleIndex:
    """Indexed AST definitions, imports, and executable statements for one module."""

    name: str
    path: Path
    is_package: bool
    definitions: dict[str, SymbolDefinition]
    imports: dict[str, ImportBinding]
    star_imports: tuple[str, ...]
    exports: tuple[str, ...] | None
    exec_statements: tuple[ast.AST, ...]


@dataclass(slots=True)
class _ModuleBuilder:
    """Mutable accumulator used while indexing one module's top-level statements."""

    name: str
    path: Path
    is_package: bool
    known_modules: set[str]
    definitions: dict[str, SymbolDefinition]
    imports: dict[str, ImportBinding]
    star_imports: list[str]
    exec_statements: list[ast.AST]
    exports: tuple[str, ...] | None = None

    def to_index(self) -> ModuleIndex:
        """Freeze accumulated module state into an immutable ``ModuleIndex``."""
        return ModuleIndex(
            name=self.name,
            path=self.path,
            is_package=self.is_package,
            definitions=self.definitions,
            imports=self.imports,
            star_imports=tuple(self.star_imports),
            exports=self.exports,
            exec_statements=tuple(self.exec_statements),
        )


@dataclass(frozen=True, slots=True)
class UnreachableFinding:
    """One unreachable module or top-level symbol."""

    kind: FindingKind
    path: str
    lineno: int
    symbol: str

    def format_line(self) -> str:
        """Format this finding with repo-relative path, line number, kind, and symbol."""
        return f"{self.path}:{self.lineno}: unreachable {self.kind} {self.symbol}"


@dataclass(frozen=True, slots=True)
class ReachabilityReport:
    """Full result of an AST entry-point reachability check."""

    entry_points: tuple[tuple[str, str], ...]
    reached_modules: frozenset[str]
    reached_symbols: frozenset[tuple[str, str]]
    all_unreachable: tuple[UnreachableFinding, ...]
    unexpected_unreachable: tuple[UnreachableFinding, ...]
    stale_allowlist: tuple[str, ...]
    stale_baseline: tuple[str, ...]
    invalid_allowlist: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """Whether no unexpected unreachable items or stale entries exist."""
        return not (self.unexpected_unreachable or self.stale_allowlist or self.stale_baseline or self.invalid_allowlist)


def load_entry_points_from_pyproject(repo_root: Path) -> list[tuple[str, str]]:
    """Read ``[project.scripts]`` entry points from ``pyproject.toml``."""
    pyproject_path = repo_root / "pyproject.toml"
    if not pyproject_path.is_file():
        return [parse_entry_point_spec(DEFAULT_ENTRY_POINT)]

    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project")
    if not isinstance(project, dict):
        return [parse_entry_point_spec(DEFAULT_ENTRY_POINT)]
    scripts = project.get("scripts")
    if not isinstance(scripts, dict) or not scripts:
        return [parse_entry_point_spec(DEFAULT_ENTRY_POINT)]

    entry_points = [parse_entry_point_spec(target) for target in scripts.values() if isinstance(target, str)]
    return entry_points or [parse_entry_point_spec(DEFAULT_ENTRY_POINT)]


def parse_entry_point_spec(spec: str) -> tuple[str, str]:
    """Parse ``module.path:symbol`` into ``(module_name, symbol_name)``."""
    module_name, separator, symbol_name = spec.partition(":")
    if not separator or not module_name or not symbol_name:
        msg = f"Invalid entry point specification {spec!r}; expected 'module.path:symbol'."
        raise ValueError(msg)
    return module_name, symbol_name


def _path_to_module_name(path: Path, src_root: Path) -> str:
    rel = path.relative_to(src_root).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _resolve_import_from(current_module: str, *, is_package: bool, node: ast.ImportFrom) -> str | None:
    if node.level == 0:
        return node.module
    parts = current_module.split(".")
    if not is_package:
        parts = parts[:-1]
    up = node.level - 1
    if up > len(parts):
        return None
    base = parts[: len(parts) - up] if up else parts
    if node.module:
        return ".".join([*base, *node.module.split(".")])
    return ".".join(base)


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    return (
        isinstance(left, ast.Name) and left.id == "__name__" and isinstance(right, ast.Constant) and right.value == "__main__"
    )


def _extract_dunder_all(stmt: ast.Assign | ast.AnnAssign) -> tuple[str, ...] | None:
    value = stmt.value
    if not isinstance(value, (ast.List, ast.Tuple)):
        return None
    return tuple(elt.value for elt in value.elts if isinstance(elt, ast.Constant) and isinstance(elt.value, str))


def _record_import_statement(
    stmt: ast.Import | ast.ImportFrom,
    *,
    current_module: str,
    is_package: bool,
    known_modules: set[str],
    imports: dict[str, ImportBinding],
    star_imports: list[str],
) -> None:
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            if alias.asname:
                imports[alias.asname] = ImportBinding(module=alias.name, symbol=None)
            else:
                top_name = alias.name.split(".")[0]
                imports[top_name] = ImportBinding(module=top_name, symbol=None)
        return

    base_mod = _resolve_import_from(current_module, is_package=is_package, node=stmt)
    if not base_mod:
        return
    for alias in stmt.names:
        if alias.name == "*":
            star_imports.append(base_mod)
            continue
        local = alias.asname or alias.name
        submodule = f"{base_mod}.{alias.name}"
        if submodule in known_modules:
            imports[local] = ImportBinding(module=submodule, symbol=None)
        else:
            imports[local] = ImportBinding(module=base_mod, symbol=alias.name)


def _record_assignment(stmt: ast.Assign | ast.AnnAssign, builder: _ModuleBuilder) -> None:
    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
    names = [target.id for target in targets if isinstance(target, ast.Name)]
    if names == ["__all__"]:
        builder.exports = _extract_dunder_all(stmt)
        return
    for name in names:
        if name != "__all__":
            builder.definitions[name] = SymbolDefinition(name, stmt, stmt.lineno, "variable")


def _is_docstring_expr(stmt: ast.Expr) -> bool:
    return isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


def _record_definition(stmt: ast.stmt, builder: _ModuleBuilder) -> bool:
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        builder.definitions[stmt.name] = SymbolDefinition(stmt.name, stmt, stmt.lineno, "function")
        return True
    if isinstance(stmt, ast.ClassDef):
        builder.definitions[stmt.name] = SymbolDefinition(stmt.name, stmt, stmt.lineno, "class")
        return True
    if isinstance(stmt, ast.TypeAlias):
        builder.definitions[stmt.name.id] = SymbolDefinition(stmt.name.id, stmt, stmt.lineno, "type_alias")
        return True
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        _record_assignment(stmt, builder)
        return True
    return False


def _index_statement(stmt: ast.stmt, builder: _ModuleBuilder, *, top_level: bool) -> None:
    if _record_definition(stmt, builder):
        return
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        _record_import_statement(
            stmt,
            current_module=builder.name,
            is_package=builder.is_package,
            known_modules=builder.known_modules,
            imports=builder.imports,
            star_imports=builder.star_imports,
        )
    elif isinstance(stmt, ast.Expr):
        if top_level and not _is_docstring_expr(stmt):
            builder.exec_statements.append(stmt)
    elif isinstance(stmt, ast.If):
        if _is_type_checking_guard(stmt):
            for nested in stmt.body:
                _index_statement(nested, builder, top_level=False)
        elif top_level and not _is_main_guard(stmt):
            builder.exec_statements.append(stmt)
    elif top_level:
        builder.exec_statements.append(stmt)


def _index_module(module_name: str, path: Path, tree: ast.Module, known_modules: set[str]) -> ModuleIndex:
    builder = _ModuleBuilder(
        name=module_name,
        path=path,
        is_package=path.name == "__init__.py",
        known_modules=known_modules,
        definitions={},
        imports={},
        star_imports=[],
        exec_statements=[],
    )
    for stmt in tree.body:
        _index_statement(stmt, builder, top_level=True)
    return builder.to_index()


def _resolve_star_imports(modules: dict[str, ModuleIndex]) -> None:
    for mod in modules.values():
        for target_name in mod.star_imports:
            target = modules.get(target_name)
            if target is None:
                continue
            exported = (
                target.exports
                if target.exports is not None
                else tuple(name for name in (*target.definitions, *target.imports) if not name.startswith("_"))
            )
            for name in exported:
                mod.imports.setdefault(name, ImportBinding(module=target_name, symbol=name))


def _attribute_chain(node: ast.Attribute) -> list[str] | None:
    parts: list[str] = [node.attr]
    current: ast.expr = node.value
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    parts.reverse()
    return parts


def _is_literal_subscript(node: ast.Subscript) -> bool:
    val = node.value
    return (isinstance(val, ast.Name) and val.id == "Literal") or (isinstance(val, ast.Attribute) and val.attr == "Literal")


def _collect_string_type_refs(expr: ast.expr, names: set[str], chains: set[tuple[str, ...]]) -> None:
    if isinstance(expr, ast.Subscript) and _is_literal_subscript(expr):
        return
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        try:
            parsed = ast.parse(expr.value, mode="eval")
        except SyntaxError:
            return
        _collect_expression_refs(parsed.body, names, chains, in_annotation=True)
        return
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr):
            _collect_string_type_refs(child, names, chains)


def _annotation_expr_for_node(node: ast.AST) -> ast.expr | None:
    if isinstance(node, ast.Call):
        fn = node.func
        is_cast = (isinstance(fn, ast.Name) and fn.id == "cast") or (isinstance(fn, ast.Attribute) and fn.attr == "cast")
        return node.args[0] if is_cast and node.args else None
    if isinstance(node, (ast.arg, ast.AnnAssign)):
        return node.annotation
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return node.returns
    if isinstance(node, ast.TypeAlias):
        return node.value
    return None


def _collect_expression_refs(
    root: ast.AST,
    names: set[str],
    chains: set[tuple[str, ...]],
    *,
    in_annotation: bool = False,
) -> None:
    for node in ast.walk(root):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            chain = _attribute_chain(node)
            if chain is not None:
                chains.add(tuple(chain))
        else:
            ann_expr = _annotation_expr_for_node(node)
            if ann_expr is not None:
                _collect_string_type_refs(ann_expr, names, chains)

    if in_annotation and isinstance(root, ast.expr):
        _collect_string_type_refs(root, names, chains)


def _collect_local_imports(
    node: ast.AST,
    *,
    current_module: str,
    is_package: bool,
    known_modules: set[str],
) -> dict[str, ImportBinding]:
    local_imports: dict[str, ImportBinding] = {}
    ignored_stars: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            _record_import_statement(
                child,
                current_module=current_module,
                is_package=is_package,
                known_modules=known_modules,
                imports=local_imports,
                star_imports=ignored_stars,
            )
    return local_imports


def _resolve_chain_to_target(
    chain: tuple[str, ...],
    bindings: dict[str, ImportBinding],
    known_modules: set[str],
) -> tuple[str, str | None] | None:
    binding = bindings.get(chain[0])
    if binding is None or binding.symbol is not None:
        return None
    base_parts = binding.module.split(".")
    full_parts = [*base_parts, *chain[1:]]
    for split_idx in range(len(full_parts), 0, -1):
        candidate_mod = ".".join(full_parts[:split_idx])
        if candidate_mod in known_modules:
            next_sym = full_parts[split_idx] if split_idx < len(full_parts) else None
            return candidate_mod, next_sym
    return None


def _parse_package_modules(src_root: Path, pkg_root: Path) -> dict[str, ModuleIndex]:
    parsed_files: dict[str, tuple[Path, ast.Module]] = {}
    for file_path in sorted(pkg_root.rglob("*.py")):
        mod_name = _path_to_module_name(file_path, src_root)
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        parsed_files[mod_name] = (file_path, tree)

    known_modules = set(parsed_files)
    modules = {
        mod_name: _index_module(mod_name, file_path, tree, known_modules)
        for mod_name, (file_path, tree) in parsed_files.items()
    }
    _resolve_star_imports(modules)
    return modules


class _ReachabilityWalker:
    """BFS reachability walker over indexed package modules."""

    def __init__(self, modules: dict[str, ModuleIndex]) -> None:
        self._modules = modules
        self._known_modules = set(modules)
        self.reached_modules: set[str] = set()
        self.reached_symbols: set[tuple[str, str]] = set()
        self._queue: deque[tuple[str, str | None]] = deque()

    def enqueue_module(self, mod_name: str) -> None:
        """Schedule a module's top-level executable statements for traversal."""
        if mod_name in self._modules and mod_name not in self.reached_modules:
            self.reached_modules.add(mod_name)
            self._queue.append((mod_name, None))

    def enqueue_symbol(self, mod_name: str, sym_name: str) -> None:
        """Schedule a symbol within a module for traversal."""
        if mod_name in self._modules and (mod_name, sym_name) not in self.reached_symbols:
            self.enqueue_module(mod_name)
            self.reached_symbols.add((mod_name, sym_name))
            self._queue.append((mod_name, sym_name))

    def _enqueue_binding(self, binding: ImportBinding) -> None:
        if binding.symbol is None:
            self.enqueue_module(binding.module)
        else:
            self.enqueue_symbol(binding.module, binding.symbol)

    def _visit_node(self, mod: ModuleIndex, node: ast.AST) -> None:
        local_imports = _collect_local_imports(
            node,
            current_module=mod.name,
            is_package=mod.is_package,
            known_modules=self._known_modules,
        )
        combined_imports = {**mod.imports, **local_imports}
        names: set[str] = set()
        chains: set[tuple[str, ...]] = set()
        _collect_expression_refs(node, names, chains)

        for name in names:
            if name in mod.definitions:
                self.enqueue_symbol(mod.name, name)
            elif name in combined_imports:
                self._enqueue_binding(combined_imports[name])

        for chain in chains:
            resolved = _resolve_chain_to_target(chain, combined_imports, self._known_modules)
            if resolved is not None:
                target_mod, target_sym = resolved
                if target_sym is None:
                    self.enqueue_module(target_mod)
                else:
                    self.enqueue_symbol(target_mod, target_sym)

    def run(self) -> None:
        """Drain the BFS work queue until all reachable modules and symbols are visited."""
        while self._queue:
            mod_name, sym_name = self._queue.popleft()
            mod = self._modules[mod_name]
            if sym_name is None:
                nodes_to_walk: tuple[ast.AST, ...] = mod.exec_statements
            elif sym_name in mod.definitions:
                nodes_to_walk = (mod.definitions[sym_name].node,)
            elif sym_name in mod.imports:
                self._enqueue_binding(mod.imports[sym_name])
                continue
            else:
                continue

            for node in nodes_to_walk:
                self._visit_node(mod, node)


def _collect_unreachable_findings(
    modules: dict[str, ModuleIndex],
    *,
    repo_root: Path,
    reached_modules: set[str],
    reached_symbols: set[tuple[str, str]],
) -> tuple[UnreachableFinding, ...]:
    findings: list[UnreachableFinding] = []
    for mod_name in sorted(modules):
        mod = modules[mod_name]
        rel_path = mod.path.relative_to(repo_root).as_posix()
        if mod_name not in reached_modules:
            if not mod.is_package:
                findings.append(UnreachableFinding(kind="module", path=rel_path, lineno=1, symbol=mod_name))
            continue

        for sym_def in sorted(mod.definitions.values(), key=lambda item: (item.lineno, item.name)):
            if sym_def.kind == "variable":
                continue
            if (mod_name, sym_def.name) not in reached_symbols:
                findings.append(
                    UnreachableFinding(
                        kind=sym_def.kind,
                        path=rel_path,
                        lineno=sym_def.lineno,
                        symbol=f"{mod_name}.{sym_def.name}",
                    ),
                )
    return tuple(findings)


def analyze_reachability(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    package_name: str = DEFAULT_PACKAGE_NAME,
    entry_points: list[tuple[str, str]] | None = None,
    allowlist: dict[str, str] | None = None,
    baseline: frozenset[str] | None = None,
) -> ReachabilityReport:
    """Analyze AST reachability from entry points across ``src/<package_name>/``."""
    resolved_root = repo_root.resolve()
    src_root = resolved_root / "src"
    pkg_root = src_root / package_name
    if not pkg_root.is_dir():
        msg = f"Package directory not found: {pkg_root}"
        raise FileNotFoundError(msg)

    resolved_entries = tuple(entry_points if entry_points is not None else load_entry_points_from_pyproject(resolved_root))
    resolved_allowlist = TEST_HOOK_ALLOWLIST if allowlist is None else allowlist
    resolved_baseline = LEGACY_DEAD_CODE_BASELINE if baseline is None else baseline

    modules = _parse_package_modules(src_root, pkg_root)
    walker = _ReachabilityWalker(modules)
    for entry_mod, entry_sym in resolved_entries:
        if entry_mod not in modules:
            msg = f"Entry point module {entry_mod!r} not found under {pkg_root}."
            raise ValueError(msg)
        walker.enqueue_symbol(entry_mod, entry_sym)
    walker.run()

    all_unreachable = _collect_unreachable_findings(
        modules,
        repo_root=resolved_root,
        reached_modules=walker.reached_modules,
        reached_symbols=walker.reached_symbols,
    )
    unreachable_names = {finding.symbol for finding in all_unreachable}
    suppressed = set(resolved_allowlist) | set(resolved_baseline)

    return ReachabilityReport(
        entry_points=resolved_entries,
        reached_modules=frozenset(walker.reached_modules),
        reached_symbols=frozenset(walker.reached_symbols),
        all_unreachable=all_unreachable,
        unexpected_unreachable=tuple(finding for finding in all_unreachable if finding.symbol not in suppressed),
        stale_allowlist=tuple(sorted(name for name in resolved_allowlist if name not in unreachable_names)),
        stale_baseline=tuple(sorted(name for name in resolved_baseline if name not in unreachable_names)),
        invalid_allowlist=tuple(sorted(name for name, reason in resolved_allowlist.items() if not reason.strip())),
    )


def format_report(report: ReachabilityReport) -> str:
    """Render a human-readable summary of reachability failures."""
    lines: list[str] = []
    if report.unexpected_unreachable:
        lines.append(f"Found {len(report.unexpected_unreachable)} unreachable module(s)/symbol(s):")
        lines.extend(f"  - {finding.format_line()}" for finding in report.unexpected_unreachable)
    if report.invalid_allowlist:
        lines.append("Allowlist entries missing a non-empty reason:")
        lines.extend(f"  - {name}" for name in report.invalid_allowlist)
    if report.stale_allowlist:
        lines.append("Stale allowlist entries (no longer unreachable; remove from TEST_HOOK_ALLOWLIST):")
        lines.extend(f"  - {name}" for name in report.stale_allowlist)
    if report.stale_baseline:
        lines.append("Stale baseline entries (no longer unreachable; remove from LEGACY_DEAD_CODE_BASELINE):")
        lines.extend(f"  - {name}" for name in report.stale_baseline)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running the AST entry-point reachability check."""
    parser = argparse.ArgumentParser(description="Check AST reachability from the package entry point.")
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Repository root directory containing src/ and pyproject.toml.",
    )
    parser.add_argument(
        "--package",
        default=DEFAULT_PACKAGE_NAME,
        help="Top-level package name under src/ (default: snc_cribl_mcp).",
    )
    parser.add_argument(
        "--entry-point",
        action="append",
        dest="entry_points",
        help="Override entry point(s) in 'module.path:symbol' form (may be passed multiple times).",
    )
    parser.add_argument(
        "--no-baseline",
        action="store_true",
        help="Ignore LEGACY_DEAD_CODE_BASELINE and report all non-allowlisted unreachable items.",
    )
    args = parser.parse_args(argv)

    parsed_entries = [parse_entry_point_spec(spec) for spec in args.entry_points] if args.entry_points else None
    use_defaults = args.package == DEFAULT_PACKAGE_NAME
    report = analyze_reachability(
        repo_root=args.root,
        package_name=args.package,
        entry_points=parsed_entries,
        allowlist=None if use_defaults else {},
        baseline=None if (use_defaults and not args.no_baseline) else frozenset(),
    )

    if report.ok:
        entry_summary = ", ".join(f"{mod}:{sym}" for mod, sym in report.entry_points)
        sys.stdout.write(
            f"AST reachability check passed ({len(report.reached_modules)} modules reached from {entry_summary}).\n",
        )
        return 0

    sys.stderr.write(f"{format_report(report)}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
