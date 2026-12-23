#!/usr/bin/env python3
"""AST entry-point reachability checker for ``src/snc_cribl_mcp/``.

Walks production source modules starting from the package console-script entry
point declared in ``pyproject.toml`` (``snc_cribl_mcp.server:main``) without
letting ``tests/`` mark production symbols reachable. Reports orphaned modules,
unreachable top-level functions, classes, type aliases, and variables,
unreachable ``__all__`` re-exports, unreachable private class methods, and
allowlist entries with no exact AST reference in ``tests/``.
"""

import argparse
import ast
import sys
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

type FindingKind = Literal["module", "function", "class", "method", "type_alias", "variable", "reexport"]
type DefinitionKind = Literal["function", "class", "type_alias", "variable"]

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKAGE_NAME = "snc_cribl_mcp"
DEFAULT_ENTRY_POINT = "snc_cribl_mcp.server:main"
_EXEMPT_METHOD_DECORATORS: frozenset[str] = frozenset({"field_validator", "model_validator", "property"})
_SELF_TEST_EXCLUDED_PATH = "tests/unit/test_dead_code_reachability.py"

# Minimal explicit allowlist for intentional test-only hooks.
# Every entry MUST include an inline comment and a non-empty reason string.
TEST_HOOK_ALLOWLIST: dict[str, str] = {
    # Called by tests/unit/test_config.py and tests/unit/test_server.py to reset
    # functools.cache / lru_cache state between isolated unit tests.
    "snc_cribl_mcp.config.clear_config_cache": (
        "Intentional test-reset hook for clearing cached config.toml state in unit tests."
    ),
    # Public synchronous Pack source validator preserved for direct synchronous
    # callers and unit tests after production MCP flows moved to async validation.
    "snc_cribl_mcp.operations.packs.validate_pack_source": (
        "Public synchronous Pack source validator retained for backwards compatibility and unit tests."
    ),
    # Called directly by tests/unit/test_version_control_jobs.py to verify batched
    # SQLite transaction pruning synchronously while production calls _prune_completed_jobs_async.
    "snc_cribl_mcp.operations.version_control_jobs.VersionControlJobManager._prune_completed_jobs": (
        "Synchronous pruning helper exercised directly by unit tests for single-transaction SQLite batching."
    ),
}

# Pre-existing unreachable modules and symbols recorded when the reachability
# gate was introduced. Removing dead code triggers a stale-baseline failure
# prompting removal from this set so dead code only shrinks over time.
LEGACY_DEAD_CODE_BASELINE: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class SymbolDefinition:
    """Top-level symbol definition discovered in a Python module."""

    name: str
    node: ast.AST
    lineno: int
    kind: DefinitionKind


@dataclass(frozen=True, slots=True)
class MethodDefinition:
    """Checked private method definition discovered on a top-level class."""

    class_name: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    lineno: int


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
    class_private_methods: dict[str, dict[str, MethodDefinition]]
    imports: dict[str, ImportBinding]
    star_imports: tuple[str, ...]
    exports: tuple[str, ...] | None
    export_lines: dict[str, int]
    reexports: dict[str, int]
    exec_statements: tuple[ast.AST, ...]


@dataclass(slots=True)
class _ModuleBuilder:
    """Mutable accumulator used while indexing one module's top-level statements."""

    name: str
    path: Path
    is_package: bool
    known_modules: set[str]
    definitions: dict[str, SymbolDefinition]
    class_private_methods: dict[str, dict[str, MethodDefinition]]
    imports: dict[str, ImportBinding]
    star_imports: list[str]
    exec_statements: list[ast.AST]
    exports: tuple[str, ...] | None = None
    export_lines: dict[str, int] | None = None

    def to_index(self) -> ModuleIndex:
        """Freeze accumulated module state into an immutable ``ModuleIndex``."""
        export_lines = self.export_lines or {}
        reexports = {
            name: lineno for name, lineno in export_lines.items() if name in self.imports and name not in self.definitions
        }
        return ModuleIndex(
            name=self.name,
            path=self.path,
            is_package=self.is_package,
            definitions=self.definitions,
            class_private_methods=self.class_private_methods,
            imports=self.imports,
            star_imports=tuple(self.star_imports),
            exports=self.exports,
            export_lines=export_lines,
            reexports=reexports,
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
    unreferenced_allowlist: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """Whether no unexpected unreachable items, unreferenced allowlist entries, or stale entries exist."""
        return not (
            self.unexpected_unreachable
            or self.stale_allowlist
            or self.stale_baseline
            or self.invalid_allowlist
            or self.unreferenced_allowlist
        )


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


def _extract_dunder_all(stmt: ast.Assign | ast.AnnAssign) -> tuple[tuple[str, ...] | None, dict[str, int]]:
    value = stmt.value
    if not isinstance(value, (ast.List, ast.Tuple)):
        return None, {}
    names: list[str] = []
    lines: dict[str, int] = {}
    for elt in value.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            names.append(elt.value)
            lines.setdefault(elt.value, elt.lineno)
    return tuple(names), lines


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
        builder.exports, builder.export_lines = _extract_dunder_all(stmt)
        return
    for name in names:
        if name != "__all__":
            builder.definitions[name] = SymbolDefinition(name, stmt, stmt.lineno, "variable")


def _is_docstring_expr(stmt: ast.Expr) -> bool:
    return isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


def _decorator_name(dec: ast.expr) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _is_private_method_name(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def _is_checked_private_method(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    if not _is_private_method_name(stmt.name):
        return False
    return not any(_decorator_name(dec) in _EXEMPT_METHOD_DECORATORS for dec in stmt.decorator_list)


def _index_class_private_methods(cls_node: ast.ClassDef) -> dict[str, MethodDefinition]:
    methods: dict[str, MethodDefinition] = {}
    for stmt in cls_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_checked_private_method(stmt):
            methods[stmt.name] = MethodDefinition(
                class_name=cls_node.name,
                name=stmt.name,
                node=stmt,
                lineno=stmt.lineno,
            )
    return methods


def _record_definition(stmt: ast.stmt, builder: _ModuleBuilder) -> bool:
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        builder.definitions[stmt.name] = SymbolDefinition(stmt.name, stmt, stmt.lineno, "function")
        return True
    if isinstance(stmt, ast.ClassDef):
        builder.definitions[stmt.name] = SymbolDefinition(stmt.name, stmt, stmt.lineno, "class")
        private_methods = _index_class_private_methods(stmt)
        if private_methods:
            builder.class_private_methods[stmt.name] = private_methods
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
        class_private_methods={},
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
        for name, lineno in mod.export_lines.items():
            if name in mod.imports and name not in mod.definitions:
                mod.reexports.setdefault(name, lineno)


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


def _collect_target_names(target: ast.AST, out: set[str]) -> None:
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_target_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_target_names(target.value, out)


def _collect_pattern_names(pattern: ast.pattern, out: set[str]) -> None:
    for node in ast.walk(pattern):
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            out.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            out.add(node.rest)


def _collect_arg_names(args: ast.arguments) -> set[str]:
    names = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg is not None:
        names.add(args.vararg.arg)
    if args.kwarg is not None:
        names.add(args.kwarg.arg)
    return names


def _collect_walrus_targets(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        return
    if isinstance(node, ast.NamedExpr):
        out.add(node.target.id)
    for child in ast.iter_child_nodes(node):
        _collect_walrus_targets(child, out)


@dataclass(frozen=True, slots=True)
class _ScopeFrame:
    """One lexical scope frame holding local bindings, local imports, and global declarations."""

    bound_locals: frozenset[str] = frozenset()
    local_imports: dict[str, ImportBinding] | None = None
    globals_declared: frozenset[str] = frozenset()


@dataclass(slots=True)
class _BindingScanContext:
    """Mutable accumulator for scanning static bindings within one function body."""

    current_module: str
    is_package: bool
    known_modules: set[str]
    bound: set[str]
    local_imports: dict[str, ImportBinding]
    globals_declared: set[str]
    nonlocals_declared: set[str]


def _scan_stmt_bindings(stmt: ast.stmt, ctx: _BindingScanContext) -> None:
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        ctx.bound.add(stmt.name)
        for dec in stmt.decorator_list:
            _collect_walrus_targets(dec, ctx.bound)
        return
    if isinstance(stmt, ast.TypeAlias):
        ctx.bound.add(stmt.name.id)
        return
    if isinstance(stmt, ast.Global):
        ctx.globals_declared.update(stmt.names)
        return
    if isinstance(stmt, ast.Nonlocal):
        ctx.nonlocals_declared.update(stmt.names)
        return
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        _record_import_statement(
            stmt,
            current_module=ctx.current_module,
            is_package=ctx.is_package,
            known_modules=ctx.known_modules,
            imports=ctx.local_imports,
            star_imports=[],
        )
        return
    _scan_simple_and_compound_bindings(stmt, ctx)


def _record_direct_stmt_bindings(stmt: ast.stmt, bound: set[str]) -> None:
    if isinstance(stmt, ast.Assign):
        for target in stmt.targets:
            _collect_target_names(target, bound)
    elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor)):
        _collect_target_names(stmt.target, bound)
    elif isinstance(stmt, ast.Delete):
        bound.update(target.id for target in stmt.targets if isinstance(target, ast.Name))
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            if item.optional_vars is not None:
                _collect_target_names(item.optional_vars, bound)
    elif isinstance(stmt, ast.Match):
        for case in stmt.cases:
            _collect_pattern_names(case.pattern, bound)


def _scan_simple_and_compound_bindings(stmt: ast.stmt, ctx: _BindingScanContext) -> None:
    _record_direct_stmt_bindings(stmt, ctx.bound)
    for child in ast.iter_child_nodes(stmt):
        if isinstance(child, ast.stmt):
            _scan_stmt_bindings(child, ctx)
        elif isinstance(child, ast.ExceptHandler):
            if child.name:
                ctx.bound.add(child.name)
            for body_stmt in child.body:
                _scan_stmt_bindings(body_stmt, ctx)
        elif isinstance(child, ast.match_case):
            if child.guard is not None:
                _collect_walrus_targets(child.guard, ctx.bound)
            for body_stmt in child.body:
                _scan_stmt_bindings(body_stmt, ctx)
        elif isinstance(child, ast.expr):
            _collect_walrus_targets(child, ctx.bound)


def _build_function_scope(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    current_module: str,
    is_package: bool,
    known_modules: set[str],
) -> _ScopeFrame:
    ctx = _BindingScanContext(
        current_module=current_module,
        is_package=is_package,
        known_modules=known_modules,
        bound=_collect_arg_names(fn.args),
        local_imports={},
        globals_declared=set(),
        nonlocals_declared=set(),
    )
    for stmt in fn.body:
        _scan_stmt_bindings(stmt, ctx)
    external = ctx.globals_declared | ctx.nonlocals_declared
    ctx.bound.difference_update(external)
    for name in external:
        ctx.local_imports.pop(name, None)
    return _ScopeFrame(
        bound_locals=frozenset(ctx.bound),
        local_imports=ctx.local_imports or None,
        globals_declared=frozenset(ctx.globals_declared),
    )


class _ScopedRefCollector:
    """Scope-aware AST visitor collecting module-scope references and local-import uses."""

    def __init__(
        self,
        mod: ModuleIndex,
        known_modules: set[str],
        *,
        enclosing_class: str | None = None,
        skip_checked_private_methods: bool = False,
    ) -> None:
        self._mod = mod
        self._known_modules = known_modules
        self._enclosing_class = enclosing_class
        self._skip_checked_private_methods = skip_checked_private_methods
        self._scopes: list[_ScopeFrame] = []
        self.module_names: set[str] = set()
        self.module_chains: set[tuple[str, ...]] = set()
        self.local_import_refs: list[ImportBinding] = []
        self.local_import_targets: list[tuple[str, str | None]] = []
        self.self_private_attrs: set[str] = set()
        self.class_private_attrs: set[tuple[str, str]] = set()
        self.other_private_attrs: set[str] = set()

    def _resolve_name(self, name: str, *, store_only: bool = False) -> None:
        for frame in reversed(self._scopes):
            if name in frame.globals_declared:
                self.module_names.add(name)
                return
            if store_only:
                continue
            if frame.local_imports is not None and name in frame.local_imports:
                self.local_import_refs.append(frame.local_imports[name])
                return
            if name in frame.bound_locals:
                return
        if not store_only:
            self.module_names.add(name)

    def _resolve_chain(self, chain: tuple[str, ...]) -> None:
        root = chain[0]
        for frame in reversed(self._scopes):
            if root in frame.globals_declared:
                self.module_chains.add(chain)
                return
            if frame.local_imports is not None and root in frame.local_imports:
                resolved = _resolve_chain_to_target(chain, frame.local_imports, self._known_modules)
                if resolved is not None:
                    self.local_import_targets.append(resolved)
                return
            if root in frame.bound_locals:
                return
        self.module_chains.add(chain)

    def _visit_string_type_refs(self, expr: ast.expr) -> None:
        if isinstance(expr, ast.Subscript) and _is_literal_subscript(expr):
            return
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            try:
                parsed = ast.parse(expr.value, mode="eval")
            except SyntaxError:
                return
            self.visit(parsed.body)
            self._visit_string_type_refs(parsed.body)
            return
        for child in ast.iter_child_nodes(expr):
            if isinstance(child, ast.expr):
                self._visit_string_type_refs(child)

    def _visit_annotation(self, expr: ast.expr | None) -> None:
        if expr is None:
            return
        self.visit(expr)
        self._visit_string_type_refs(expr)

    def _push_type_params(self, type_params: list[ast.type_param]) -> bool:
        if not type_params:
            return False
        param_names = frozenset(
            param.name for param in type_params if isinstance(param, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple))
        )
        self._scopes.append(_ScopeFrame(bound_locals=param_names))
        for param in type_params:
            for child in ast.iter_child_nodes(param):
                if isinstance(child, ast.expr):
                    self._visit_annotation(child)
        return True

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

        pushed_type_params = self._push_type_params(node.type_params)
        try:
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                self._visit_annotation(arg.annotation)
            if node.args.vararg is not None:
                self._visit_annotation(node.args.vararg.annotation)
            if node.args.kwarg is not None:
                self._visit_annotation(node.args.kwarg.annotation)
            self._visit_annotation(node.returns)

            fn_frame = _build_function_scope(
                node,
                current_module=self._mod.name,
                is_package=self._mod.is_package,
                known_modules=self._known_modules,
            )
            self._scopes.append(fn_frame)
            try:
                for stmt in node.body:
                    self.visit(stmt)
            finally:
                self._scopes.pop()
        finally:
            if pushed_type_params:
                self._scopes.pop()

    def _visit_lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self._scopes.append(_ScopeFrame(bound_locals=frozenset(_collect_arg_names(node.args))))
        try:
            self.visit(node.body)
        finally:
            self._scopes.pop()

    def _visit_comprehension(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        generators = node.generators
        if not generators:
            return
        self.visit(generators[0].iter)
        comp_targets: set[str] = set()
        for gen in generators:
            _collect_target_names(gen.target, comp_targets)
        self._scopes.append(_ScopeFrame(bound_locals=frozenset(comp_targets)))
        try:
            for if_expr in generators[0].ifs:
                self.visit(if_expr)
            for gen in generators[1:]:
                self.visit(gen.iter)
                for if_expr in gen.ifs:
                    self.visit(if_expr)
            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                if node.value is not None:
                    self.visit(node.value)
            else:
                self.visit(node.elt)
        finally:
            self._scopes.pop()

    def _visit_class(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        pushed_type_params = self._push_type_params(node.type_params)
        is_target_class = self._skip_checked_private_methods and self._enclosing_class == node.name
        prev_enclosing = self._enclosing_class
        prev_skip = self._skip_checked_private_methods
        if not is_target_class:
            self._enclosing_class = None
            self._skip_checked_private_methods = False
        try:
            for base in node.bases:
                self.visit(base)
            for kw in node.keywords:
                self.visit(kw.value)
            for stmt in node.body:
                if is_target_class and _is_checked_private_method(stmt):
                    continue
                self.visit(stmt)
        finally:
            self._enclosing_class = prev_enclosing
            self._skip_checked_private_methods = prev_skip
            if pushed_type_params:
                self._scopes.pop()

    def _visit_type_alias(self, node: ast.TypeAlias) -> None:
        pushed_type_params = self._push_type_params(node.type_params)
        try:
            self._visit_annotation(node.value)
        finally:
            if pushed_type_params:
                self._scopes.pop()

    def _visit_call(self, node: ast.Call) -> None:
        fn = node.func
        is_cast = (isinstance(fn, ast.Name) and fn.id == "cast") or (isinstance(fn, ast.Attribute) and fn.attr == "cast")
        if is_cast and node.args:
            self._visit_string_type_refs(node.args[0])
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def _visit_except_handler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        pushed = bool(node.name and not self._scopes)
        if pushed and node.name:
            self._scopes.append(_ScopeFrame(bound_locals=frozenset({node.name})))
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            if pushed:
                self._scopes.pop()

    def _visit_scoped_node(self, node: ast.AST) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._visit_function(node)
        elif isinstance(node, ast.Lambda):
            self._visit_lambda(node)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            self._visit_comprehension(node)
        elif isinstance(node, ast.ClassDef):
            self._visit_class(node)
        elif isinstance(node, ast.TypeAlias):
            self._visit_type_alias(node)
        elif isinstance(node, ast.ExceptHandler):
            self._visit_except_handler(node)
        else:
            return False
        return True

    def _visit_special_node(self, node: ast.AST) -> bool:
        if isinstance(node, ast.AnnAssign):
            self._visit_annotation(node.annotation)
            self.visit(node.target)
            if node.value is not None:
                self.visit(node.value)
            return True
        if isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                self._resolve_name(node.target.id)
            else:
                self.visit(node.target)
            self.visit(node.value)
            return True
        if isinstance(node, ast.Call):
            self._visit_call(node)
            return True
        return isinstance(node, (ast.Import, ast.ImportFrom))

    def _record_private_attr(self, node: ast.Attribute) -> None:
        if not _is_private_method_name(node.attr):
            return
        if isinstance(node.value, ast.Name):
            if self._enclosing_class is not None and node.value.id in {"self", "cls"}:
                self.self_private_attrs.add(node.attr)
                return
            if node.value.id in self._mod.class_private_methods:
                self.class_private_attrs.add((node.value.id, node.attr))
                return
        self.other_private_attrs.add(node.attr)

    def visit(self, node: ast.AST) -> None:
        """Traverse an AST node while maintaining lexical scope frames."""
        if isinstance(node, ast.Name):
            self._resolve_name(node.id, store_only=isinstance(node.ctx, ast.Store))
        elif isinstance(node, ast.Attribute):
            chain = _attribute_chain(node)
            if chain is not None:
                self._resolve_chain(tuple(chain))
            self._record_private_attr(node)
            self.visit(node.value)
        elif not self._visit_scoped_node(node) and not self._visit_special_node(node):
            for child in ast.iter_child_nodes(node):
                self.visit(child)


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
        self.reached_methods: set[tuple[str, str, str]] = set()
        self._module_other_private_attrs: dict[str, set[str]] = {}
        self._queue: deque[tuple[str, str | None, str | None]] = deque()

    def enqueue_module(self, mod_name: str) -> None:
        """Schedule a module's top-level executable statements for traversal."""
        if mod_name in self._modules and mod_name not in self.reached_modules:
            self.reached_modules.add(mod_name)
            self._queue.append((mod_name, None, None))

    def enqueue_symbol(self, mod_name: str, sym_name: str) -> None:
        """Schedule a symbol within a module for traversal."""
        if mod_name in self._modules and (mod_name, sym_name) not in self.reached_symbols:
            self.enqueue_module(mod_name)
            self.reached_symbols.add((mod_name, sym_name))
            self._queue.append((mod_name, sym_name, None))

    def enqueue_method(self, mod_name: str, class_name: str, method_name: str) -> None:
        """Schedule a checked private method on a reached class for traversal."""
        key = (mod_name, class_name, method_name)
        if (
            mod_name in self._modules
            and method_name in self._modules[mod_name].class_private_methods.get(class_name, {})
            and key not in self.reached_methods
        ):
            self.reached_methods.add(key)
            self._queue.append(key)

    def _enqueue_binding(self, binding: ImportBinding) -> None:
        if binding.symbol is None:
            self.enqueue_module(binding.module)
        else:
            self.enqueue_symbol(binding.module, binding.symbol)

    def _enqueue_target(self, target_mod: str, target_sym: str | None) -> None:
        if target_sym is None:
            self.enqueue_module(target_mod)
        else:
            self.enqueue_symbol(target_mod, target_sym)

    def _enqueue_self_private_method(self, mod: ModuleIndex, class_name: str, attr: str) -> None:
        if attr in mod.class_private_methods.get(class_name, {}):
            self.enqueue_method(mod.name, class_name, attr)
            return
        cls_def = mod.definitions.get(class_name)
        if cls_def is None or not isinstance(cls_def.node, ast.ClassDef):
            return
        for base in cls_def.node.bases:
            if isinstance(base, ast.Name) and attr in mod.class_private_methods.get(base.id, {}):
                self.enqueue_method(mod.name, base.id, attr)

    def _enqueue_other_private_attr(self, mod: ModuleIndex, attr: str) -> None:
        self._module_other_private_attrs.setdefault(mod.name, set()).add(attr)
        for class_name, methods in mod.class_private_methods.items():
            if attr in methods and (mod.name, class_name) in self.reached_symbols:
                self.enqueue_method(mod.name, class_name, attr)

    def _enqueue_collected_private_attrs(
        self,
        mod: ModuleIndex,
        collector: _ScopedRefCollector,
        *,
        enclosing_class: str | None,
    ) -> None:
        if enclosing_class is not None:
            for attr in collector.self_private_attrs:
                self._enqueue_self_private_method(mod, enclosing_class, attr)

        for class_name, attr in collector.class_private_attrs:
            if (mod.name, class_name) in self.reached_symbols:
                self.enqueue_method(mod.name, class_name, attr)

        for attr in collector.other_private_attrs:
            self._enqueue_other_private_attr(mod, attr)

    def _visit_node(
        self,
        mod: ModuleIndex,
        node: ast.AST,
        *,
        enclosing_class: str | None = None,
        skip_checked_private_methods: bool = False,
    ) -> None:
        collector = _ScopedRefCollector(
            mod,
            self._known_modules,
            enclosing_class=enclosing_class,
            skip_checked_private_methods=skip_checked_private_methods,
        )
        collector.visit(node)

        for name in collector.module_names:
            if name in mod.definitions or name in mod.imports:
                self.enqueue_symbol(mod.name, name)
            if enclosing_class is not None and name in mod.class_private_methods.get(enclosing_class, {}):
                self.enqueue_method(mod.name, enclosing_class, name)

        for binding in collector.local_import_refs:
            self._enqueue_binding(binding)

        for chain in collector.module_chains:
            resolved = _resolve_chain_to_target(chain, mod.imports, self._known_modules)
            if resolved is not None:
                self._enqueue_target(*resolved)

        for target_mod, target_sym in collector.local_import_targets:
            self._enqueue_target(target_mod, target_sym)

        self._enqueue_collected_private_attrs(mod, collector, enclosing_class=enclosing_class)

    def _visit_reached_definition(self, mod: ModuleIndex, sym_name: str, sym_def: SymbolDefinition) -> None:
        if sym_def.kind != "class":
            self._visit_node(mod, sym_def.node)
            return
        for pending_attr in self._module_other_private_attrs.get(mod.name, ()):
            if pending_attr in mod.class_private_methods.get(sym_name, {}):
                self.enqueue_method(mod.name, sym_name, pending_attr)
        self._visit_node(
            mod,
            sym_def.node,
            enclosing_class=sym_name,
            skip_checked_private_methods=True,
        )

    def run(self) -> None:
        """Drain the BFS work queue until all reachable modules, symbols, and methods are visited."""
        while self._queue:
            mod_name, sym_name, method_name = self._queue.popleft()
            mod = self._modules[mod_name]
            if method_name is not None and sym_name is not None:
                method_def = mod.class_private_methods.get(sym_name, {}).get(method_name)
                if method_def is not None:
                    self._visit_node(mod, method_def.node, enclosing_class=sym_name)
                continue

            if sym_name is None:
                for node in mod.exec_statements:
                    self._visit_node(mod, node)
                continue

            if sym_name in mod.definitions:
                self._visit_reached_definition(mod, sym_name, mod.definitions[sym_name])
            elif sym_name in mod.imports:
                self._enqueue_binding(mod.imports[sym_name])


def _collect_unreachable_findings(
    modules: dict[str, ModuleIndex],
    *,
    repo_root: Path,
    reached_modules: set[str],
    reached_symbols: set[tuple[str, str]],
    reached_methods: set[tuple[str, str, str]],
) -> tuple[UnreachableFinding, ...]:
    findings: list[UnreachableFinding] = []
    for mod_name in sorted(modules):
        mod = modules[mod_name]
        rel_path = mod.path.relative_to(repo_root).as_posix()
        if mod_name not in reached_modules:
            if not mod.is_package:
                findings.append(UnreachableFinding(kind="module", path=rel_path, lineno=1, symbol=mod_name))
            continue

        module_findings = [
            UnreachableFinding(
                kind=sym_def.kind,
                path=rel_path,
                lineno=sym_def.lineno,
                symbol=f"{mod_name}.{sym_def.name}",
            )
            for sym_def in mod.definitions.values()
            if (mod_name, sym_def.name) not in reached_symbols
        ]
        module_findings.extend(
            UnreachableFinding(
                kind="reexport",
                path=rel_path,
                lineno=lineno,
                symbol=f"{mod_name}.{name}",
            )
            for name, lineno in mod.reexports.items()
            if (mod_name, name) not in reached_symbols
        )
        for class_name, methods in mod.class_private_methods.items():
            if (mod_name, class_name) not in reached_symbols:
                continue
            module_findings.extend(
                UnreachableFinding(
                    kind="method",
                    path=rel_path,
                    lineno=method_def.lineno,
                    symbol=f"{mod_name}.{class_name}.{method_def.name}",
                )
                for method_def in methods.values()
                if (mod_name, class_name, method_def.name) not in reached_methods
            )
        module_findings.sort(key=lambda item: (item.lineno, item.symbol))
        findings.extend(module_findings)
    return tuple(findings)


def _add_module_prefixes(module_name: str, out: set[str]) -> None:
    parts = module_name.split(".")
    out.update(".".join(parts[:idx]) for idx in range(1, len(parts) + 1))


def _record_test_ast_node(node: ast.AST, imported_modules: set[str], referenced_names: set[str]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            _add_module_prefixes(alias.name, imported_modules)
            referenced_names.add(alias.name.rsplit(".", 1)[-1])
    elif isinstance(node, ast.ImportFrom):
        if node.module:
            _add_module_prefixes(node.module, imported_modules)
        for alias in node.names:
            if alias.name == "*":
                continue
            referenced_names.add(alias.name)
            if node.module:
                imported_modules.add(f"{node.module}.{alias.name}")
    elif isinstance(node, ast.Name):
        referenced_names.add(node.id)
    elif isinstance(node, ast.Attribute):
        referenced_names.add(node.attr)


def _collect_test_ast_references(repo_root: Path) -> tuple[set[str], set[str]]:
    """Collect exact AST imported modules and symbol names referenced under ``tests/``."""
    imported_modules: set[str] = set()
    referenced_names: set[str] = set()
    tests_root = repo_root / "tests"
    if not tests_root.is_dir():
        return imported_modules, referenced_names

    for file_path in sorted(tests_root.rglob("*.py")):
        if file_path.relative_to(repo_root).as_posix() == _SELF_TEST_EXCLUDED_PATH:
            continue
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            _record_test_ast_node(node, imported_modules, referenced_names)
    return imported_modules, referenced_names


def _find_unreferenced_allowlist_entries(
    repo_root: Path,
    allowlist: dict[str, str],
    known_modules: set[str],
) -> tuple[str, ...]:
    if not allowlist:
        return ()
    imported_modules, referenced_names = _collect_test_ast_references(repo_root)
    unreferenced: list[str] = []
    for entry in sorted(allowlist):
        if entry in known_modules:
            if entry not in imported_modules:
                unreferenced.append(entry)
        else:
            leaf_name = entry.rsplit(".", 1)[-1]
            if leaf_name not in referenced_names:
                unreferenced.append(entry)
    return tuple(unreferenced)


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
        reached_methods=walker.reached_methods,
    )
    unreachable_names = {finding.symbol for finding in all_unreachable}
    suppressed = set(resolved_allowlist) | set(resolved_baseline)
    unreferenced_allowlist = _find_unreferenced_allowlist_entries(
        resolved_root,
        resolved_allowlist,
        set(modules),
    )

    return ReachabilityReport(
        entry_points=resolved_entries,
        reached_modules=frozenset(walker.reached_modules),
        reached_symbols=frozenset(walker.reached_symbols),
        all_unreachable=all_unreachable,
        unexpected_unreachable=tuple(finding for finding in all_unreachable if finding.symbol not in suppressed),
        stale_allowlist=tuple(sorted(name for name in resolved_allowlist if name not in unreachable_names)),
        stale_baseline=tuple(sorted(name for name in resolved_baseline if name not in unreachable_names)),
        invalid_allowlist=tuple(sorted(name for name, reason in resolved_allowlist.items() if not reason.strip())),
        unreferenced_allowlist=unreferenced_allowlist,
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
    if report.unreferenced_allowlist:
        lines.append("Unreferenced allowlist entries (no AST reference in tests/; remove dead code and allowlist entry):")
        lines.extend(f"  - {name}" for name in report.unreferenced_allowlist)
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
