"""Tests and pytest gate for AST entry-point reachability."""

import importlib.util
import sys
import time
from pathlib import Path
from typing import Protocol, cast

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_dead_code.py"


class _FindingLike(Protocol):
    kind: str
    path: str
    lineno: int
    symbol: str

    def format_line(self) -> str: ...


class _ReportLike(Protocol):
    entry_points: tuple[tuple[str, str], ...]
    reached_modules: frozenset[str]
    reached_symbols: frozenset[tuple[str, str]]
    all_unreachable: tuple[_FindingLike, ...]
    unexpected_unreachable: tuple[_FindingLike, ...]
    stale_allowlist: tuple[str, ...]
    stale_baseline: tuple[str, ...]
    invalid_allowlist: tuple[str, ...]

    @property
    def ok(self) -> bool: ...


class _CheckerModule(Protocol):
    TEST_HOOK_ALLOWLIST: dict[str, str]
    LEGACY_DEAD_CODE_BASELINE: frozenset[str]

    def analyze_reachability(
        self,
        *,
        repo_root: Path = ...,
        package_name: str = ...,
        entry_points: list[tuple[str, str]] | None = None,
        allowlist: dict[str, str] | None = None,
        baseline: frozenset[str] | None = None,
    ) -> _ReportLike: ...

    def format_report(self, report: _ReportLike) -> str: ...

    def main(self, argv: list[str] | None = None) -> int: ...


def _load_checker() -> _CheckerModule:
    module_name = "_snc_cribl_mcp_check_dead_code"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return cast("_CheckerModule", existing)

    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    if spec is None or spec.loader is None:
        msg = f"Unable to load reachability checker from {SCRIPT_PATH}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return cast("_CheckerModule", module)


CHECKER = _load_checker()


def _write_file(root: Path, rel_path: str, content: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _write_minimal_pyproject(root: Path, entry_point: str = "demo_pkg.server:main") -> None:
    _write_file(
        root,
        "pyproject.toml",
        f'[project]\nname = "demo_pkg"\n\n[project.scripts]\ndemo = "{entry_point}"\n',
    )


def test_production_entry_point_reachability_gate() -> None:
    """Enforce zero new unreachable modules/symbols and zero stale allowlist/baseline entries."""
    started = time.perf_counter()
    report = CHECKER.analyze_reachability(repo_root=REPO_ROOT)
    elapsed = time.perf_counter() - started

    assert report.ok, CHECKER.format_report(report)
    assert elapsed < 2.0, f"Reachability check took {elapsed:.2f}s (budget: < 2.0s)"
    assert ("snc_cribl_mcp.server", "main") in report.entry_points
    assert ("snc_cribl_mcp.resources", "register") in report.reached_symbols
    assert ("snc_cribl_mcp.tools.list_groups", "register") in report.reached_symbols
    assert ("snc_cribl_mcp.tools.version_control", "register") in report.reached_symbols
    assert "snc_cribl_mcp.config.clear_config_cache" in CHECKER.TEST_HOOK_ALLOWLIST
    assert "snc_cribl_mcp.server.main" not in CHECKER.TEST_HOOK_ALLOWLIST


def test_unreachable_function_fails_even_when_imported_by_tests(tmp_path: Path) -> None:
    """Detect unreachable functions in reached modules even if tests/ imports them."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .helpers import live_helper\n\ndef main() -> int:\n    return live_helper()\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/helpers.py",
        "def live_helper() -> int:\n    return 1\n\ndef dead_helper() -> int:\n    return 2\n",
    )
    _write_file(
        tmp_path,
        "tests/unit/test_helpers.py",
        "from demo_pkg.helpers import dead_helper\n\nassert dead_helper() == 2\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )

    assert not report.ok
    assert [(f.path, f.lineno, f.kind, f.symbol) for f in report.unexpected_unreachable] == [
        ("src/demo_pkg/helpers.py", 4, "function", "demo_pkg.helpers.dead_helper"),
    ]
    formatted = CHECKER.format_report(report)
    assert "src/demo_pkg/helpers.py:4: unreachable function demo_pkg.helpers.dead_helper" in formatted


def test_unreachable_module_variable_fails_while_referenced_constant_passes(tmp_path: Path) -> None:
    """Detect unreachable top-level variables/constants while allowing referenced ones."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .constants import LIVE_LIMIT\n\ndef main() -> int:\n    return LIVE_LIMIT\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/constants.py",
        "LIVE_LIMIT = 42\nDEAD_LIMIT = 99\n",
    )

    failing_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )

    assert not failing_report.ok
    assert [(f.path, f.lineno, f.kind, f.symbol) for f in failing_report.unexpected_unreachable] == [
        ("src/demo_pkg/constants.py", 2, "variable", "demo_pkg.constants.DEAD_LIMIT"),
    ]
    formatted = CHECKER.format_report(failing_report)
    assert "src/demo_pkg/constants.py:2: unreachable variable demo_pkg.constants.DEAD_LIMIT" in formatted

    _write_file(
        tmp_path,
        "src/demo_pkg/constants.py",
        "LIVE_LIMIT = 42\n",
    )

    passing_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )

    assert passing_report.ok, CHECKER.format_report(passing_report)


def test_orphaned_module_fails_even_when_reexported_in_init_and_tested(tmp_path: Path) -> None:
    """Detect orphaned modules even if __init__.py re-exports them and tests/ imports them."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/models/__init__.py",
        "from .orphan import OrphanModel\n\n__all__ = ['OrphanModel']\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/models/live.py",
        "class LiveModel:\n    pass\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/models/orphan.py",
        "class OrphanModel:\n    pass\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .models.live import LiveModel\n\ndef main() -> LiveModel:\n    return LiveModel()\n",
    )
    _write_file(
        tmp_path,
        "tests/unit/test_orphan.py",
        "from demo_pkg.models.orphan import OrphanModel\n\nassert OrphanModel()\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )

    assert not report.ok
    assert [(f.path, f.lineno, f.kind, f.symbol) for f in report.unexpected_unreachable] == [
        ("src/demo_pkg/models/orphan.py", 1, "module", "demo_pkg.models.orphan"),
    ]


def test_resolves_imports_decorators_bases_reexports_type_aliases_and_cast(tmp_path: Path) -> None:
    """Trace all Python syntax constructs used in live production wiring without false positives."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/decorators.py",
        "from collections.abc import Callable\n\ndef tag[T](fn: Callable[[], T]) -> Callable[[], T]:\n    return fn\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/types_mod.py",
        "class BaseThing:\n    pass\n\ntype ThingAlias = BaseThing\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/reexport.py",
        "from demo_pkg.types_mod import BaseThing, ThingAlias\n\n__all__ = ['BaseThing', 'ThingAlias']\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/lazy.py",
        "from typing import cast\n\nclass _Forward:\n    pass\n\ndef lazy_call(x: object) -> '_Forward':\n"
        "    return cast('_Forward', x)\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "import demo_pkg.decorators\n"
        "from .reexport import BaseThing, ThingAlias\n\n"
        "class Derived(BaseThing):\n"
        "    pass\n\n"
        "def _register() -> ThingAlias:\n"
        "    from .lazy import lazy_call\n"
        "    lazy_call(Derived())\n"
        "    return Derived()\n\n"
        "_register()\n\n"
        "@demo_pkg.decorators.tag\n"
        "def main() -> int:\n"
        "    return 0\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )

    assert report.ok, CHECKER.format_report(report)


def test_allowlist_and_stale_entry_enforcement(tmp_path: Path) -> None:
    """Allowlisted test hooks pass; stale allowlist/baseline entries and empty reasons fail."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "def main() -> int:\n    return 0\n\ndef reset_cache() -> None:\n    pass\n",
    )

    valid_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={"demo_pkg.server.reset_cache": "Test-only cache reset hook."},
        baseline=frozenset(),
    )
    assert valid_report.ok, CHECKER.format_report(valid_report)

    stale_allowlist_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={
            "demo_pkg.server.reset_cache": "Test-only cache reset hook.",
            "demo_pkg.server.main": "Stale because main is reachable.",
        },
        baseline=frozenset(),
    )
    assert not stale_allowlist_report.ok
    assert stale_allowlist_report.stale_allowlist == ("demo_pkg.server.main",)

    empty_reason_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={"demo_pkg.server.reset_cache": "   "},
        baseline=frozenset(),
    )
    assert not empty_reason_report.ok
    assert empty_reason_report.invalid_allowlist == ("demo_pkg.server.reset_cache",)

    stale_baseline_report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={"demo_pkg.server.reset_cache": "Test-only cache reset hook."},
        baseline=frozenset({"demo_pkg.server.deleted_symbol"}),
    )
    assert not stale_baseline_report.ok
    assert stale_baseline_report.stale_baseline == ("demo_pkg.server.deleted_symbol",)


def test_cli_exit_codes_and_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify standalone CLI returns 0 on clean packages and 1 with details on dead code."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(tmp_path, "src/demo_pkg/server.py", "def main() -> int:\n    return 0\n")

    code_ok = CHECKER.main(["--root", str(tmp_path), "--package", "demo_pkg", "--no-baseline"])
    captured_ok = capsys.readouterr()
    assert code_ok == 0
    assert "AST reachability check passed" in captured_ok.out

    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "def main() -> int:\n    return 0\n\ndef unused_fn() -> int:\n    return 1\n",
    )
    code_fail = CHECKER.main(["--root", str(tmp_path), "--package", "demo_pkg", "--no-baseline"])
    captured_fail = capsys.readouterr()
    assert code_fail == 1
    assert "src/demo_pkg/server.py:4: unreachable function demo_pkg.server.unused_fn" in captured_fail.err


def test_unused_dunder_all_passthrough_reexport_fails_and_supports_allowlist_and_baseline(tmp_path: Path) -> None:
    """Detect unused __all__ passthrough re-exports and honor allowlist/baseline suppression and staleness."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/pool.py",
        "def close_pool() -> int:\n    return 1\n\ndef open_pool() -> int:\n    return 2\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/client.py",
        "from .pool import close_pool, open_pool\n\n"
        "def connect() -> int:\n"
        "    return open_pool()\n\n"
        "__all__ = [\n"
        '    "close_pool",\n'
        '    "connect",\n'
        "]\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .client import connect\n"
        "from .pool import close_pool\n\n"
        "def main() -> int:\n"
        "    return connect() + close_pool()\n",
    )

    failing = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )
    assert not failing.ok
    assert [(f.path, f.lineno, f.kind, f.symbol) for f in failing.unexpected_unreachable] == [
        ("src/demo_pkg/client.py", 7, "reexport", "demo_pkg.client.close_pool"),
    ]
    assert "src/demo_pkg/client.py:7: unreachable reexport demo_pkg.client.close_pool" in CHECKER.format_report(failing)

    allowlisted = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={"demo_pkg.client.close_pool": "Intentional test hook re-export."},
        baseline=frozenset(),
    )
    assert allowlisted.ok, CHECKER.format_report(allowlisted)

    baselined = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset({"demo_pkg.client.close_pool"}),
    )
    assert baselined.ok, CHECKER.format_report(baselined)

    # Wiring a caller through demo_pkg.client makes the allowlist and baseline entries stale.
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .client import close_pool, connect\n\ndef main() -> int:\n    return connect() + close_pool()\n",
    )
    stale = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={"demo_pkg.client.close_pool": "No longer unused."},
        baseline=frozenset({"demo_pkg.client.close_pool"}),
    )
    assert not stale.ok
    assert stale.stale_allowlist == ("demo_pkg.client.close_pool",)
    assert stale.stale_baseline == ("demo_pkg.client.close_pool",)


def test_live_dunder_all_reexports_pass_when_used_externally_or_internally(tmp_path: Path) -> None:
    """Allow __all__ re-exports used by reached callers or referenced inside the same module."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/origin.py",
        "def internal_used() -> int:\n    return 1\n\ndef external_used() -> int:\n    return 2\n",
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/facade.py",
        "from .origin import external_used, internal_used\n\n"
        "def run_facade() -> int:\n"
        "    return internal_used()\n\n"
        '__all__ = ["external_used", "internal_used", "run_facade"]\n',
    )
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from .facade import external_used, run_facade\n\ndef main() -> int:\n    return run_facade() + external_used()\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )
    assert report.ok, CHECKER.format_report(report)


def test_local_scope_bindings_do_not_mask_unreachable_top_level_symbols(tmp_path: Path) -> None:
    """Shadowed local vars, params, loops, with/except/walrus, and comprehensions must not mark module defs live."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from contextlib import nullcontext\n\n"
        "def dead_param() -> int:\n"
        "    return 1\n\n"
        "DEAD_LOCAL = 2\n"
        "DEAD_FOR = 3\n"
        "DEAD_WITH = 4\n"
        "DEAD_EXCEPT = 5\n"
        "DEAD_WALRUS = 6\n"
        "DEAD_COMP = 7\n"
        "DEAD_NONLOCAL = 8\n\n"
        "def _worker(dead_param: int) -> int:\n"
        "    DEAD_LOCAL = dead_param + 1\n"
        "    total = DEAD_LOCAL\n"
        "    for DEAD_FOR in [1, 2]:\n"
        "        total += DEAD_FOR\n"
        "    with nullcontext(3) as DEAD_WITH:\n"
        "        total += DEAD_WITH\n"
        "    try:\n"
        "        raise ValueError\n"
        "    except ValueError as DEAD_EXCEPT:\n"
        "        total += len(str(DEAD_EXCEPT))\n"
        "    if (DEAD_WALRUS := 4) > 0:\n"
        "        total += DEAD_WALRUS\n"
        "    total += sum(DEAD_COMP for DEAD_COMP in [1, 2])\n"
        "    DEAD_NONLOCAL = 10\n"
        "    def _nested() -> int:\n"
        "        nonlocal DEAD_NONLOCAL\n"
        "        DEAD_NONLOCAL += 1\n"
        "        return DEAD_NONLOCAL\n"
        "    return total + _nested()\n\n"
        "def main() -> int:\n"
        "    return _worker(1)\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )
    assert not report.ok
    assert {f.symbol for f in report.unexpected_unreachable} == {
        "demo_pkg.server.dead_param",
        "demo_pkg.server.DEAD_LOCAL",
        "demo_pkg.server.DEAD_FOR",
        "demo_pkg.server.DEAD_WITH",
        "demo_pkg.server.DEAD_EXCEPT",
        "demo_pkg.server.DEAD_WALRUS",
        "demo_pkg.server.DEAD_COMP",
        "demo_pkg.server.DEAD_NONLOCAL",
    }


def test_global_defaults_decorators_annotations_and_class_methods_remain_reachable(tmp_path: Path) -> None:
    """Respect global bindings, defaults, decorators, annotations, and whole-body ClassDef traversal."""
    _write_minimal_pyproject(tmp_path)
    _write_file(tmp_path, "src/demo_pkg/__init__.py", "")
    _write_file(
        tmp_path,
        "src/demo_pkg/server.py",
        "from collections.abc import Callable\n\n"
        "COUNTER = 0\n"
        "DEFAULT_STEP = 2\n\n"
        "class ResultType:\n"
        "    pass\n\n"
        "class ForwardReturn:\n"
        "    pass\n\n"
        "def mark_handler(fn: Callable[..., int]) -> Callable[..., int]:\n"
        "    return fn\n\n"
        "class ModelWithValidator:\n"
        "    def unused_protocol_method(self, value: int) -> int:\n"
        "        return value + 1\n\n"
        "    @property\n"
        "    def computed_prop(self) -> int:\n"
        "        return 1\n\n"
        "@mark_handler\n"
        "def _compute(\n"
        "    DEFAULT_STEP: int = DEFAULT_STEP,\n"
        "    ResultType: ResultType | None = None,\n"
        ") -> 'ForwardReturn | int':\n"
        "    global COUNTER\n"
        "    COUNTER += DEFAULT_STEP\n"
        "    _ = ResultType\n"
        "    _ = ModelWithValidator()\n"
        "    return COUNTER\n\n"
        "def main() -> int:\n"
        "    result = _compute()\n"
        "    return result if isinstance(result, int) else 0\n",
    )

    report = CHECKER.analyze_reachability(
        repo_root=tmp_path,
        package_name="demo_pkg",
        allowlist={},
        baseline=frozenset(),
    )
    assert report.ok, CHECKER.format_report(report)
