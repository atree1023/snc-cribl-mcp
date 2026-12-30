"""Combine component and operation changes into a reviewable, serializable report."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace

from .changes import RANK, Change, Diff, highest
from .contracts import ERROR_STATUS, Contract, owner
from .impact import BY_ROUTE, CATALOG, Review, mapping_warnings, route_key
from .inputs import Object, Snapshot


@dataclass(slots=True)
class Component:
    """An individual change set shared by all operations using this type."""

    status: str
    risk: str
    changes: list[Change]
    operations: list[str]


@dataclass(slots=True)
class Operation:
    """A changed route and its known local consumers."""

    status: str
    risk: str
    old_id: str | None
    new_id: str | None
    changes: list[Change]
    components: dict[str, str]
    impact: Review | None
    error_only: bool = False
    possible_replacement: str | None = None


@dataclass(slots=True)
class Report:
    """The complete result, independent of Markdown display limits."""

    before: Object
    after: Object
    summary: Object
    operations: dict[str, Operation]
    components: dict[str, Component]
    documentation_only: list[str]
    missing_from_both: list[str]
    warnings: list[str]


def _status(name: str, before: Object, after: Object) -> str:
    if name not in after:
        return "removed"
    if name not in before:
        return "added"
    return "changed"


@dataclass(slots=True)
class _Affected:
    """Component risks and roles reached through changed pointers only."""

    risks: dict[str, str] = field(default_factory=dict)
    roles: set[str] = field(default_factory=set)

    def record(self, name: str, risk: str, roles: set[str]) -> None:
        self.risks[name] = highest([self.risks.get(name, risk), risk])
        self.roles.update(roles)


def _component(old: Contract, new: Contract, pointer: str, roles: set[str], docs: list[str]) -> Component | None:
    left, right = old.target(pointer), new.target(pointer)
    if left is None:
        return Component("added", "additive", [], [])
    if right is None:
        return Component("removed", "review", [], [])
    diff = Diff(old, new, roles)
    changes = list(diff.walk(left, right))
    if changes:
        prefix = pointer.removeprefix(owner(pointer))
        if prefix:
            # A scalar compared at the root uses a synthetic /schema location.
            # For a fragment the pointer itself already names that schema.
            scalar = isinstance(left, bool) or isinstance(right, bool)
            changes = [replace(c, location=prefix if scalar else prefix + c.location) for c in changes]
        return Component("changed", highest([c.risk for c in changes]), changes, [])
    if diff.documentation_changed:
        docs.append(pointer)
    return None


type Consumers = dict[str, dict[str, set[str]]]
type Comparisons = dict[tuple[str, frozenset[str]], Component | None]


def _consumers(old: Contract, new: Contract) -> dict[str, Consumers]:
    """Group by owner for reporting, retaining the exact target and role for each consumer."""
    result: dict[str, Consumers] = defaultdict(dict)
    for pointer in sorted(old.uses.keys() | new.uses.keys()):
        previous, current = old.uses.get(pointer, {}), new.uses.get(pointer, {})
        result[owner(pointer)][pointer] = {
            op: previous.get(op, set()) | current.get(op, set()) for op in sorted(previous.keys() | current.keys())
        }
    return result


def _merge_fragments(root: Component | None, comparisons: Comparisons) -> Component | None:
    """Combine positional changes with the owner's edits, keeping the strongest signal per edit."""
    if root and root.status != "changed":
        return root
    edits: dict[tuple[str, str | None, str | None], Change] = {}
    for subject in comparisons.values():
        if subject is None:
            continue
        for change in subject.changes:
            identity = (change.location, change.before, change.after)
            previous = edits.get(identity)
            if previous is None or RANK[change.risk] < RANK[previous.risk]:
                edits[identity] = change
    if not edits:
        return root
    return Component("changed", highest([change.risk for change in edits.values()]), list(edits.values()), [])


def _propagate(
    old: Contract, new: Contract, name: str, consumers: Consumers, affected: dict[str, _Affected], docs: list[str]
) -> Component | None:
    # Walk each distinct subtree and role set once. A shared definition can
    # tighten a POST input while only changing the values a GET may return.
    roles = {role for usage in consumers.get(name, {}).values() for role in usage}
    component = _component(old, new, name, roles, docs)
    if component is None and consumers.keys() <= {name}:
        return None
    cache: Comparisons = {(name, frozenset(roles)): component}
    changed: set[str] = set()
    for pointer, operations in consumers.items():
        for op, usage in operations.items():
            key = (pointer, frozenset(usage))
            if key not in cache:
                cache[key] = _component(old, new, pointer, usage, [])
            if subject := cache[key]:
                changed.add(op)
                affected[op].record(name, subject.risk, usage)
    if consumers.keys() - {name}:
        component = _merge_fragments(component, cache)
    if component:
        component.operations = sorted(changed)
    return component


def _components(old: Contract, new: Contract, docs: list[str]) -> tuple[dict[str, Component], dict[str, _Affected]]:
    result: dict[str, Component] = {}
    affected: dict[str, _Affected] = defaultdict(_Affected)
    consumers = _consumers(old, new)
    for name in sorted(old.components.keys() | new.components.keys()):
        if name.startswith("#/components/examples/"):
            if old.components.get(name) != new.components.get(name):
                docs.append(name)
            continue
        notes: list[str] = []
        if component := _propagate(old, new, name, consumers.get(name, {}), affected, notes):
            result[name] = component
        else:
            docs.extend(notes)
    return result, affected


def _error_only(changes: list[Change], roles: set[str]) -> bool:
    """Keep common error schema churn out of otherwise unchanged workflows."""
    for change in changes:
        prefix, _, code = change.location.removeprefix("/").partition("/")
        if prefix != "responses" or not ERROR_STATUS.fullmatch(code.partition("/")[0]):
            return False
    return roles <= {"error"}


def _operations(old: Contract, new: Contract, affected: dict[str, _Affected], docs: list[str]) -> dict[str, Operation]:
    result: dict[str, Operation] = {}
    for name in sorted(old.operations.keys() | new.operations.keys()):
        left, right = old.operations.get(name, {}), new.operations.get(name, {})
        status = _status(name, old.operations, new.operations)
        dependencies = affected.get(name, _Affected())
        components = dependencies.risks
        changes: list[Change] = []
        if status == "changed":
            diff = Diff(old, new, set())
            changes = list(diff.walk(left, right))
            if not changes and not components:
                if diff.documentation_changed:
                    docs.append(name)
                continue
            risk = highest([*(c.risk for c in changes), *components.values()])
        else:
            risk = "breaking" if status == "removed" else "additive"
        error_only = status == "changed" and _error_only(changes, dependencies.roles)
        result[name] = Operation(
            status,
            risk,
            left.get("operationId"),
            right.get("operationId"),
            changes,
            components,
            BY_ROUTE.get(route_key(name)),
            error_only,
        )
    _pair_replacements(result)
    return result


def _pair_replacements(operations: dict[str, Operation]) -> None:
    """Call out method swaps and path moves without losing either side of the diff."""
    added = {name: op for name, op in operations.items() if op.status == "added"}
    for name, op in operations.items():
        if op.status != "removed":
            continue
        matches = [
            key
            for key, candidate in added.items()
            if key.partition(" ")[2] == name.partition(" ")[2] or (op.old_id and op.old_id == candidate.new_id)
        ]
        if len(matches) == 1:
            op.possible_replacement = matches[0]
            op.impact = op.impact or added[matches[0]].impact


def _suggested_tests(operations: dict[str, Operation]) -> list[str]:
    tests = {test for op in operations.values() if op.impact and not op.error_only for test in op.impact.tests}
    if any(op.error_only and op.impact for op in operations.values()):
        tests.update({"tests/unit/test_validation_errors.py", "tests/unit/test_error_sanitization.py"})
    return sorted(tests)


def _summary(old: Contract, new: Contract, operations: dict[str, Operation], components: dict[str, Component]) -> Object:
    mapped = {name: op for name, op in operations.items() if op.impact}
    priority = {name: op for name, op in mapped.items() if op.risk == "breaking"}
    return {
        "operations_before": len(old.operations),
        "operations_after": len(new.operations),
        "by_status": dict(Counter(o.status for o in operations.values())),
        "by_risk": dict(Counter(o.risk for o in operations.values())),
        "mapped_operations": len(mapped),
        "mapped_by_risk": dict(Counter(o.risk for o in mapped.values())),
        "mapped_error_only": sum(o.error_only for o in mapped.values()),
        "components": len(components),
        "error_only": sum(o.error_only for o in operations.values()),
        "tools": sorted({tool for op in mapped.values() if op.impact for tool in op.impact.tools}),
        "priority_operations": sorted(priority),
        "priority_tests": _suggested_tests(priority),
        "tests": _suggested_tests(mapped),
    }


def compare(before: Snapshot, after: Snapshot) -> Report:
    """Compare one independent pair of releases using references from both sides."""
    old = Contract.load(before)
    new = Contract.load(after)
    docs: list[str] = []
    components, affected = _components(old, new, docs)
    operations = _operations(old, new, affected, docs)
    observed = {route_key(op) for op in old.operations.keys() | new.operations.keys()}
    missing = sorted(op for op in CATALOG if route_key(op) not in observed)
    warnings = old.warnings | new.warnings | set(mapping_warnings())
    if old.metadata["openapi"] != new.metadata["openapi"]:
        warnings.add("The OpenAPI dialect changed. Check schema interpretation and SDK generation.")
    summary = _summary(old, new, operations, components)
    return Report(old.metadata, new.metadata, summary, operations, components, docs, missing, sorted(warnings))
