"""Combine component and operation changes into a reviewable, serializable report."""

from collections import Counter, defaultdict
from dataclasses import dataclass

from .changes import Change, Diff, highest
from .contracts import ERROR_STATUS, Contract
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


def _components(old: Contract, new: Contract, docs: list[str]) -> tuple[dict[str, Component], dict[str, dict[str, str]]]:
    result: dict[str, Component] = {}
    affected: dict[str, dict[str, str]] = defaultdict(dict)
    for name in sorted(old.components.keys() | new.components.keys()):
        left, right = old.components.get(name), new.components.get(name)
        if name.startswith("#/components/examples/"):
            if left != right:
                docs.append(name)
            continue
        previous, current = old.uses.get(name, {}), new.uses.get(name, {})
        roles = {op: previous.get(op, set()) | current.get(op, set()) for op in previous.keys() | current.keys()}
        status = _status(name, old.components, new.components)
        diff = Diff(old, new, set().union(*roles.values()))
        changes = list(diff.walk(left, right)) if status == "changed" else []
        if status == "changed" and not changes:
            if diff.documentation_changed:
                docs.append(name)
            continue
        risk = highest([c.risk for c in changes]) if changes else ("review" if status == "removed" else "additive")
        result[name] = Component(status, risk, changes, sorted(roles))
        # A shared schema can tighten POST inputs while only changing the set
        # of values GET may return. Keep each operation's own risk in that case.
        by_role = {frozenset(diff.roles): risk}
        for op, usage in roles.items():
            key = frozenset(usage)
            if changes and key not in by_role:
                by_role[key] = highest([c.risk for c in Diff(old, new, usage).walk(left, right)])
            affected[op][name] = by_role.get(key, risk)
    return result, affected


def _error_only(name: str, changes: list[Change], components: dict[str, str], old: Contract, new: Contract) -> bool:
    """Keep common error schema churn out of otherwise unchanged workflows."""
    for change in changes:
        prefix, _, code = change.location.removeprefix("/").partition("/")
        if prefix != "responses" or not ERROR_STATUS.fullmatch(code.partition("/")[0]):
            return False
    return all(
        (old.uses.get(key, {}).get(name, set()) | new.uses.get(key, {}).get(name, set())) == {"error"} for key in components
    )


def _operations(old: Contract, new: Contract, affected: dict[str, dict[str, str]], docs: list[str]) -> dict[str, Operation]:
    result: dict[str, Operation] = {}
    for name in sorted(old.operations.keys() | new.operations.keys()):
        left, right = old.operations.get(name, {}), new.operations.get(name, {})
        status = _status(name, old.operations, new.operations)
        components = affected.get(name, {})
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
        error_only = status == "changed" and _error_only(name, changes, components, old, new)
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
