"""Concise Markdown for review, keeping the complete dataset available in JSON."""

from collections import Counter, defaultdict
from collections.abc import Iterable

from .changes import RANK, Change
from .comparison import Report
from .impact import CATALOG, Review
from .inputs import Object

_LABEL = {"breaking": "Potential break", "review": "Review", "additive": "Addition"}
_HASH_LEN = 12


def _code(text: str) -> str:
    return "`" + " ".join(text.replace("`", "'").split()) + "`"


def _names(names: Iterable[str]) -> str:
    return ", ".join(_code(n) for n in sorted(set(names)))


def _limited(rows: list[str], limit: int) -> list[str]:
    if not limit or len(rows) <= limit:
        return rows
    return [*rows[:limit], f"- {len(rows) - limit} more. Use `--limit 0` or `--json` for all entries."]


def _snapshot(meta: Object) -> str:
    ident = meta["commit"] or meta["sha256"]
    return f"{_code(meta['file'])} {_code(meta['version'])} ({_code(ident[:_HASH_LEN])})"


def _format(change: Change) -> str:
    before = "absent" if change.before is None else _code(change.before)
    after = "absent" if change.after is None else _code(change.after)
    return f"{_code(change.location)} · {change.reason} · {before} → {after}"


def _error_detail(change: Change) -> str:
    """Combine newly described statuses across different response shapes."""
    if change.reason in {"response status added", "response status removed"}:
        return f"{_code(change.location)} {change.reason.split()[-1]}"
    return _format(change)


def _deprecations(report: Report, limit: int) -> list[str]:
    """Keep newly deprecated inputs visible even in large releases with many higher-risk changes."""
    rows: list[tuple[bool, str]] = []
    for name, subject in (report.operations | report.components).items():
        for change in subject.changes:
            if change.reason == "newly deprecated":
                mapped = (
                    bool(report.operations[name].impact)
                    if name in report.operations
                    else any(report.operations[op].impact for op in report.components[name].operations)
                )
                at = change.location.removesuffix("/deprecated")
                rows.append((not mapped, f"- {_code(name)}" + (f" · {_code(at)}" if at else "")))
    if not rows:
        return []
    return ["### Newly deprecated", "", *_limited([row for _, row in sorted(rows)], limit), ""]


def _component_rows(report: Report) -> list[tuple[bool, int, str]]:
    rows: list[tuple[bool, int, str]] = []
    for name, component in report.components.items():
        mapped = sum(report.operations[op].impact is not None for op in component.operations)
        owner = f"{_code(name.removeprefix('#/components/'))} ({mapped}/{len(component.operations)} mapped)"
        if component.status != "changed":
            rows.append((not mapped, RANK[component.risk], f"{component.status} {owner}"))
        rows.extend(
            (not mapped, RANK[change.risk], f"{owner} · {_format(change)}")
            for change in component.changes
            if change.reason != "newly deprecated"
        )
    return rows


def _findings(report: Report, limit: int) -> list[str]:
    endpoints: list[tuple[bool, int, str]] = []
    rows: list[tuple[bool, int, str]] = []
    shared: Counter[str] = Counter()
    for name, op in report.operations.items():
        if op.status != "changed":
            detail = f"{op.status} {_code(name)}"
            if op.possible_replacement:
                detail += f" · possible replacement {_code(op.possible_replacement)}"
            endpoints.append((not op.impact, RANK[op.risk], detail))
        for change in op.changes:
            if change.location.startswith(("/responses/4", "/responses/5")):
                shared[_error_detail(change)] += 1
            elif change.reason != "newly deprecated":
                rows.append((not op.impact, RANK[change.risk], f"{_code(name)} · {_format(change)}"))
    rows.extend(_component_rows(report))
    labels = {rank: _LABEL[key] for key, rank in RANK.items()}
    lines = _deprecations(report, limit)
    for title, entries in (("Added and removed operations", endpoints), ("Contract changes", rows)):
        if entries:
            lines.extend([f"### {title}", ""])
            lines.extend(_limited([f"- **{labels[rank]}** · {text}" for _, rank, text in sorted(entries)], limit))
            lines.append("")
    if shared:
        lines.extend(["### Error responses", ""])
        changes = [f"- {detail} on {n} {'operation' if n == 1 else 'operations'}" for detail, n in shared.most_common()]
        lines.extend(_limited(changes, limit))
    return lines


def _review_group(area: str, entries: list[tuple[str, Review]]) -> list[str]:
    transports = ", ".join(sorted({review.transport for _, review in entries}))
    return [
        f"#### {area} · {transports}",
        "",
        *sorted({review.check for _, review in entries}),
        "",
        "- Operations · " + _names(op for op, _ in entries),
        "- Tools · " + _names(t for _, review in entries for t in review.tools),
        "- Inspect · " + _names(m for _, review in entries for m in review.modules),
        "",
    ]


def _test_command(label: str, tests: list[str]) -> list[str]:
    command = "uv run pytest --no-cov " + " ".join(tests)
    return [label, "", "~~~sh", command, "~~~", ""]


def _actions(report: Report, limit: int) -> list[str]:
    areas: dict[str, list[tuple[str, Review]]] = defaultdict(list)
    others: list[str] = []
    errors: list[str] = []
    ordered = sorted(report.operations.items(), key=lambda pair: (RANK[pair[1].risk], pair[0]))
    for name, op in ordered:
        if not op.impact:
            others.append(f"- {_code(name)} · {op.status} · {_LABEL[op.risk]}")
        elif op.error_only:
            errors.append(name)
        else:
            areas[op.impact.area].append((name, op.impact))
    lines: list[str] = []
    if areas or errors:
        lines.extend(["### MCP review", ""])
        for area, entries in areas.items():
            lines.extend(_review_group(area, entries))
        if errors:
            lines.extend(
                [
                    (
                        f"Mapped operations with changes confined to error responses · {len(errors)}. "
                        "Check shared HTTP and SDK exception handling in `operations/common.py` "
                        "and `operations/validation_errors.py`."
                    ),
                    "",
                ]
            )
        tests = report.summary["tests"]
        first = report.summary["priority_tests"]
        lines.extend(["### Suggested tests", ""])
        if first and first != tests:
            lines.extend(_test_command("Start with the potential breaks", first))
            lines.extend(_test_command("Cover the remaining affected areas", sorted(set(tests) - set(first))))
        else:
            lines.extend(_test_command("Run from the MCP repository", tests))
    if others:
        lines.extend(["### Changed operations without a known MCP mapping", "", *_limited(others, limit), ""])
    return lines


def _section(report: Report, limit: int) -> list[str]:
    summary = report.summary
    status, risk, mapped = summary["by_status"], summary["by_risk"], summary["mapped_by_risk"]
    lines = [
        f"## {_snapshot(report.before)} → {_snapshot(report.after)}",
        "",
        f"**Affected operations** · {len(report.operations)} total, {summary['mapped_operations']} mapped to MCP",
        "",
        (
            f"Operation count · {summary['operations_before']} → {summary['operations_after']} "
            f"({status.get('added', 0)} added, {status.get('removed', 0)} removed, "
            f"{status.get('changed', 0)} modified directly or through references)."
        ),
        "",
        "| Change | All operations | Mapped to MCP |",
        "| --- | ---: | ---: |",
        *(f"| {label} | {risk.get(key, 0)} | {mapped.get(key, 0)} |" for key, label in _LABEL.items()),
        "",
        (
            f"- Changed components · {summary['components']}\n"
            f"- Changes confined to error responses · {summary['error_only']} ({summary['mapped_error_only']} mapped)\n"
            f"- Documentation or examples only · {len(report.documentation_only)}"
        ),
        "",
    ]
    if "control-plane-v2" in report.after["file"]:
        lines.extend(["This section covers v2. Check the corresponding v1 contract before changing current v1 callers.", ""])
    if report.summary["priority_operations"]:
        lines.extend(["### Check first", ""])
        groups: dict[str, list[str]] = defaultdict(list)
        for name in report.summary["priority_operations"]:
            impact = report.operations[name].impact
            if impact:
                groups[impact.area].append(name)
        lines.extend(f"- **{area}** · {_names(names)}" for area, names in sorted(groups.items()))
        lines.append("")
    if report.warnings:
        lines.extend(["### Comparison limitations", "", *_limited(["- " + w for w in report.warnings], limit), ""])
    if report.components or report.operations:
        lines.extend([*_findings(report, limit), ""])
    else:
        detail = (
            "No structural changes detected in the comparable portions."
            if report.warnings
            else "No structural changes detected."
        )
        lines.extend([detail, ""])
        if report.documentation_only:
            lines.extend(
                [
                    "### Documentation and examples",
                    "",
                    *_limited(["- " + _code(name) for name in report.documentation_only], limit),
                    "",
                ]
            )
    lines.extend(_actions(report, limit))
    if report.missing_from_both:
        areas = Counter(CATALOG[name].area for name in report.missing_from_both)
        lines.extend(
            [
                "### Routes outside these specs",
                "",
                (
                    f"Neither snapshot covers {len(report.missing_from_both)} routes in the MCP review map. "
                    "See `missing_from_both` in JSON for the exact methods and paths."
                ),
                "",
                ", ".join(f"{area} ({n})" for area, n in areas.most_common()),
                "",
            ]
        )
    return lines


def markdown(reports: list[Report], limit: int) -> str:
    """Render each spec separately to keep preview and shipped APIs distinct."""
    lines = [
        "# Cribl API change review",
        "",
        (
            "This offline comparison suggests where to inspect code and run tests. "
            "Check potential breaks against the installed SDK and actual responses."
        ),
        "",
    ]
    for report in reports:
        lines.extend(_section(report, limit))
    return "\n".join(lines)
