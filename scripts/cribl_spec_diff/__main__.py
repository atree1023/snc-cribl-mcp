"""Generate a local Cribl API changelog and a focused MCP review plan."""

import argparse
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path

from .changes import RANK
from .comparison import Report, compare
from .inputs import DEFAULT_REPO, Snapshot, from_git, history, previous, revision, spec_path
from .markdown import markdown


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO, help="Spec clone (default: sibling cribl-openapi-spec)")
    parser.add_argument("--spec", action="append", help="Filename under specs/ (repeatable, default: control-plane.yml)")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--base", help="Old Git ref (default: previous commit touching each selected file)")
    baseline.add_argument("--since-report", type=Path, help="Use each spec's ending revision in a reviewed JSON report")
    parser.add_argument("--head", help="New Git ref (default: HEAD)")
    parser.add_argument("--history", type=int, metavar="N", help="List the last N commits touching each selected file and exit")
    parser.add_argument(
        "--files", nargs=2, type=Path, metavar=("OLD", "NEW"), help="Compare two local YAML/JSON files without Git"
    )
    parser.add_argument("--markdown", type=Path, metavar="PATH", help="Write Markdown to PATH instead of stdout")
    parser.add_argument("--json", type=Path, metavar="PATH", help="Also write all findings and review mappings as JSON")
    parser.add_argument("--limit", type=int, default=20, help="Markdown detail rows per section (default: 20, 0 for all)")
    parser.add_argument(
        "--fail-on",
        choices=["breaking", "review"],
        help="Exit 1 on mapped operations at this risk or higher, or incomplete comparison warnings",
    )
    return parser


def _validate(args: argparse.Namespace) -> dict[str, str]:
    if args.limit < 0 or (args.history is not None and args.history <= 0):
        msg = "--limit must be nonnegative and --history must be positive."
        raise ValueError(msg)
    if args.files and any((args.spec, args.base, args.head, args.history, args.since_report)):
        msg = "Use --files alone or choose Git revisions with --spec, --base and --head."
        raise ValueError(msg)
    if args.history and any((args.base, args.since_report, args.markdown, args.json, args.fail_on)):
        msg = "--history lists available revisions. Omit comparison and output options."
        raise ValueError(msg)
    reviewed = _reviewed_revisions(args.since_report) if args.since_report else {}
    inputs = args.files or [args.repo / spec_path(s) for s in args.spec or reviewed or ["control-plane"]]
    if args.since_report:
        inputs.append(args.since_report)
    outputs = [path.resolve() for path in (args.markdown, args.json) if path]
    if len(set(outputs)) != len(outputs) or set(outputs).intersection(p.resolve() for p in inputs):
        msg = "Output paths must differ from each other and the input files."
        raise ValueError(msg)
    return reviewed


def _reviewed_revisions(path: Path) -> dict[str, str]:
    """Use explicit Git provenance only. Never infer a revision from a version string."""
    document = json.loads(path.read_bytes())
    if not isinstance(document, dict) or document.get("schema_version") != 1 or not document.get("reports"):
        msg = f"{path} must be a schema_version 1 comparison report."
        raise ValueError(msg)
    bases: dict[str, str] = {}
    for report in document["reports"]:
        meta = report["after"]
        name, commit = meta["file"], meta["commit"]
        if (
            not isinstance(commit, str)
            or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit)
            or name in bases
            or name != spec_path(name)
        ):
            msg = f"{path} must contain one Git revision per spec. Check {name!r}."
            raise ValueError(msg)
        bases[name] = commit
    return bases


def _read(args: argparse.Namespace) -> list[Report]:
    reviewed = _validate(args)
    if args.files:
        left, right = args.files
        return [compare(Snapshot(str(left), left.read_bytes()), Snapshot(str(right), right.read_bytes()))]
    head = revision(args.repo, args.head or "HEAD")
    base = revision(args.repo, args.base) if args.base else None
    reports: list[Report] = []
    for path in dict.fromkeys(spec_path(s) for s in args.spec or reviewed or ["control-plane"]):
        if reviewed and path not in reviewed:
            msg = f"No reviewed baseline for {path} in {args.since_report}."
            raise ValueError(msg)
        if args.history:
            lines = history(args.repo, path, head, args.history)
            sys.stdout.write("\n".join([path, *lines, ""]))
        else:
            old = revision(args.repo, reviewed[path]) if reviewed else base or previous(args.repo, path, head)
            reports.append(compare(from_git(args.repo, path, old), from_git(args.repo, path, head)))
    return reports


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _output(args: argparse.Namespace, reports: list[Report]) -> None:
    rendered = markdown(reports, args.limit)
    if args.json:
        document = {"schema_version": 1, "reports": [asdict(r) for r in reports]}
        _write(args.json, json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    if args.markdown:
        _write(args.markdown, rendered)
    else:
        sys.stdout.write(rendered)


def main(argv: list[str] | None = None) -> int:
    """Compare local snapshots and optionally gate on relevant API drift."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        reports = _read(args)
        if reports:
            _output(args, reports)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        parser.error(str(exc))
    if args.fail_on and any(
        r.warnings or any(op.impact and RANK[op.risk] <= RANK[args.fail_on] for op in r.operations.values()) for r in reports
    ):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
