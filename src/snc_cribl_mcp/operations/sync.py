"""Aggregate copy and sync-validation helpers for Cribl leaders."""

import asyncio
import json
import re
import re._parser as re_parser  # ruff: ignore[import-private-name]  # ty: ignore[import-not-found]
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Literal, cast

import httpx
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore

from ..client.cribl_client import ResolvedControlPlane, connect_server_pair, resolve_optional_security, resolve_security
from ..models.json_types import JsonValue, canonical_json_digest
from .common import (
    HTTP_NOT_FOUND,
    exception_detail,
    extract_item_id,
    gather_bounded,
    join_path,
    normalize_group_text,
    select_group_match,
)
from .common import GroupMatchField as CommonGroupMatchField
from .redaction import redact_sensitive_values
from .resource_actions import (
    ResourceKind,
    ResourceSpec,
    _hydrate_lookup_content,
    append_resource,
    canonicalize_resource_item,
    create_resource,
    get_resource,
    get_resource_spec,
    group_copy_payload,
    list_resource,
    update_resource,
)
from .semantic_diff import compare_config_objects

_MAX_DIFF_PATHS = 25
_MAX_VALIDATE_RESPONSE_BYTES = 900_000
_DEFAULT_COPY_CONCURRENCY = 5
MAX_ITEM_PATTERN_LENGTH = 4096
MAX_ITEM_PATTERN_TOKENS = 256
MAX_ITEM_PATTERN_DEPTH = 32
MAX_ITEM_REGEX_LENGTH = 256
_REGEX_GUIDANCE = "Use item_pattern wildcards or simpler regex syntax."
_ASCII_UPPER_MIN = 65
_ASCII_UPPER_MAX = 90
_ASCII_LOWER_MIN = 97
_ASCII_LOWER_MAX = 122
_ASCII_CASE_OFFSET = 32
_REPEAT_OPCODES = frozenset({re_parser.MAX_REPEAT, re_parser.MIN_REPEAT, re_parser.POSSESSIVE_REPEAT})
_BACKREF_OPCODES = frozenset({re_parser.GROUPREF, re_parser.GROUPREF_EXISTS})
_LOOKAROUND_OPCODES = frozenset({re_parser.ASSERT, re_parser.ASSERT_NOT})
_CATEGORY_RANGES: dict[object, tuple[tuple[int, int], ...]] = {
    re_parser.CATEGORY_DIGIT: ((48, 57),),
    re_parser.CATEGORY_UNI_DIGIT: ((48, 57),),
    re_parser.CATEGORY_SPACE: ((9, 13), (32, 32)),
    re_parser.CATEGORY_UNI_SPACE: ((9, 13), (32, 32)),
    re_parser.CATEGORY_WORD: ((48, 57), (65, 90), (95, 95), (97, 122)),
    re_parser.CATEGORY_UNI_WORD: ((48, 57), (65, 90), (95, 95), (97, 122)),
}
_SELECTOR_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bNOT\b|[^\s()]+", re.IGNORECASE)
type GroupMatchField = CommonGroupMatchField | Literal["passthrough"]
type CompareKind = ResourceKind | Literal["raw"]
type ItemPredicate = Callable[[str], bool]
type CopyInspection = tuple[str, dict[str, Any], dict[str, Any] | None, dict[str, Any]]


@dataclass(frozen=True, slots=True)
class ResolvedGroupSelector:
    """Describe how a group selector mapped to a concrete group identifier."""

    selector: str
    group_id: str
    matched_by: GroupMatchField
    name: str | None = None
    description: str | None = None

    def as_dict(self) -> dict[str, str | None]:
        """Return a JSON-friendly representation of the resolved selector."""
        return {
            "selector": self.selector,
            "id": self.group_id,
            "matched_by": self.matched_by,
            "name": self.name,
            "description": self.description,
        }


def _all_predicates(predicates: tuple[ItemPredicate, ...]) -> ItemPredicate:
    """Return a predicate that requires every child predicate to match."""

    def _matches(item_id: str) -> bool:
        return all(predicate(item_id) for predicate in predicates)

    return _matches


def _any_predicates(predicates: tuple[ItemPredicate, ...]) -> ItemPredicate:
    """Return a predicate that requires at least one child predicate to match."""

    def _matches(item_id: str) -> bool:
        return any(predicate(item_id) for predicate in predicates)

    return _matches


def _not_predicate(predicate: ItemPredicate) -> ItemPredicate:
    """Return a predicate that negates another predicate."""

    def _matches(item_id: str) -> bool:
        return not predicate(item_id)

    return _matches


def _wildcard_predicate(pattern: str, *, case_sensitive: bool) -> ItemPredicate:
    """Compile one wildcard pattern into an item-id predicate."""
    if not pattern:
        msg = "Wildcard item patterns must not be blank."
        raise ValueError(msg)
    expected = pattern if case_sensitive else pattern.casefold()

    def _matches(item_id: str) -> bool:
        candidate = item_id if case_sensitive else item_id.casefold()
        return fnmatchcase(candidate, expected)

    return _matches


def _exact_predicate(expected: str) -> ItemPredicate:
    """Compile one exact item id into an item-id predicate."""

    def _matches(item_id: str) -> bool:
        return item_id == expected

    return _matches


@dataclass(frozen=True, slots=True)
class _LeadingChars:
    """Represent the set of characters a regex branch can match at its first position."""

    matches_any: bool = False
    ranges: tuple[tuple[int, int], ...] = ()


def _expand_case_ranges(lo: int, hi: int, *, ignore_case: bool) -> list[tuple[int, int]]:
    """Expand a character codepoint range to include ASCII case equivalents when case-insensitive."""
    ranges = [(lo, hi)]
    if not ignore_case:
        return ranges
    if lo == hi:
        char = chr(lo)
        ranges.extend(
            (ord(folded), ord(folded)) for folded in (char.lower(), char.upper()) if len(folded) == 1 and ord(folded) != lo
        )
        return ranges
    if lo <= _ASCII_UPPER_MAX and hi >= _ASCII_UPPER_MIN:
        ranges.append((max(lo, _ASCII_UPPER_MIN) + _ASCII_CASE_OFFSET, min(hi, _ASCII_UPPER_MAX) + _ASCII_CASE_OFFSET))
    if lo <= _ASCII_LOWER_MAX and hi >= _ASCII_LOWER_MIN:
        ranges.append((max(lo, _ASCII_LOWER_MIN) - _ASCII_CASE_OFFSET, min(hi, _ASCII_LOWER_MAX) - _ASCII_CASE_OFFSET))
    return ranges


def _merge_leading(parts: Iterable[_LeadingChars]) -> _LeadingChars:
    """Combine multiple leading character matchers into their union."""
    ranges: list[tuple[int, int]] = []
    for part in parts:
        if part.matches_any:
            return _LeadingChars(matches_any=True)
        ranges.extend(part.ranges)
    return _LeadingChars(ranges=tuple(ranges))


def _leading_overlaps(left: _LeadingChars, right: _LeadingChars) -> bool:
    """Return True when two leading character matchers can match a common character."""
    if left.matches_any or right.matches_any:
        return True
    return any(
        left_lo <= right_hi and right_lo <= left_hi for left_lo, left_hi in left.ranges for right_lo, right_hi in right.ranges
    )


def _charset_leading(items: Iterable[tuple[object, object]], *, ignore_case: bool) -> _LeadingChars:
    """Compute the leading character matcher for a regex character class."""
    ranges: list[tuple[int, int]] = []
    for item_op, item_av in items:
        if item_op == re_parser.NEGATE:
            return _LeadingChars(matches_any=True)
        if item_op == re_parser.LITERAL:
            codepoint = cast("int", item_av)
            ranges.extend(_expand_case_ranges(codepoint, codepoint, ignore_case=ignore_case))
        elif item_op == re_parser.RANGE:
            lo, hi = cast("tuple[int, int]", item_av)
            ranges.extend(_expand_case_ranges(lo, hi, ignore_case=ignore_case))
        elif item_op == re_parser.CATEGORY and item_av in _CATEGORY_RANGES:
            ranges.extend(_CATEGORY_RANGES[item_av])
        else:
            return _LeadingChars(matches_any=True)
    return _LeadingChars(ranges=tuple(ranges))


def _branch_leading(branches: Iterable[Iterable[tuple[object, object]]], *, ignore_case: bool) -> _LeadingChars | None:
    """Compute the leading character matcher across all alternation branches, or None if any is nullable."""
    branch_matchers: list[_LeadingChars] = []
    for branch in branches:
        leading = _subpattern_leading(branch, ignore_case=ignore_case)
        if leading is None:
            return None
        branch_matchers.append(leading)
    return _merge_leading(branch_matchers)


def _node_leading(op: object, av: object, *, ignore_case: bool) -> _LeadingChars | None:
    """Return the leading character matcher for one parsed regex node, or None if nullable."""
    result: _LeadingChars | None = _LeadingChars(matches_any=True)
    if op == re_parser.LITERAL:
        codepoint = cast("int", av)
        result = _LeadingChars(ranges=tuple(_expand_case_ranges(codepoint, codepoint, ignore_case=ignore_case)))
    elif op == re_parser.IN:
        result = _charset_leading(cast("Iterable[tuple[object, object]]", av), ignore_case=ignore_case)
    elif op == re_parser.CATEGORY and av in _CATEGORY_RANGES:
        result = _LeadingChars(ranges=_CATEGORY_RANGES[av])
    elif op == re_parser.SUBPATTERN:
        _, add_flags, del_flags, subpattern = cast("tuple[object, int, int, Iterable[tuple[object, object]]]", av)
        next_ignore_case = (ignore_case or bool(add_flags & re.IGNORECASE)) and not bool(del_flags & re.IGNORECASE)
        result = _subpattern_leading(subpattern, ignore_case=next_ignore_case)
    elif op == re_parser.ATOMIC_GROUP:
        result = _subpattern_leading(cast("Iterable[tuple[object, object]]", av), ignore_case=ignore_case)
    elif op == re_parser.BRANCH:
        _, branches = cast("tuple[object, list[Iterable[tuple[object, object]]]]", av)
        result = _branch_leading(branches, ignore_case=ignore_case)
    elif op in _REPEAT_OPCODES:
        min_repeat, _, subpattern = cast("tuple[int, int, Iterable[tuple[object, object]]]", av)
        result = None if min_repeat == 0 else _subpattern_leading(subpattern, ignore_case=ignore_case)
    return result


def _subpattern_leading(subpattern: Iterable[tuple[object, object]], *, ignore_case: bool) -> _LeadingChars | None:
    """Return the leading character matcher for a parsed subpattern, or None if nullable."""
    for op, av in subpattern:
        if op == re_parser.AT:
            continue
        return _node_leading(op, av, ignore_case=ignore_case)
    return None


def _validate_quantified_branches(
    branches: Iterable[Iterable[tuple[object, object]]],
    *,
    ignore_case: bool,
    field_name: str,
) -> None:
    """Reject quantified alternations with empty/nullable or overlapping branches."""
    seen: list[_LeadingChars] = []
    for branch in branches:
        leading = _subpattern_leading(branch, ignore_case=ignore_case)
        if leading is None:
            msg = f"{field_name} must not use quantified groups with empty or nullable alternation branches. {_REGEX_GUIDANCE}"
            raise ValueError(msg)
        if any(_leading_overlaps(previous, leading) for previous in seen):
            msg = f"{field_name} must not use quantified groups with overlapping alternation branches. {_REGEX_GUIDANCE}"
            raise ValueError(msg)
        seen.append(leading)


def _validate_regex_node(
    op: object,
    av: object,
    *,
    inside_repeat: bool,
    ignore_case: bool,
    field_name: str,
) -> None:
    """Validate one parsed regex AST node against backtracking constructs."""
    if op in _BACKREF_OPCODES:
        msg = f"{field_name} must not use backreferences or conditional group references. {_REGEX_GUIDANCE}"
        raise ValueError(msg)
    if op in _LOOKAROUND_OPCODES:
        msg = f"{field_name} must not use lookaround assertions. {_REGEX_GUIDANCE}"
        raise ValueError(msg)
    if op in _REPEAT_OPCODES:
        min_repeat, max_repeat, subpattern = cast("tuple[int, int, Iterable[tuple[object, object]]]", av)
        if inside_repeat and (min_repeat != max_repeat or max_repeat > 1):
            msg = f"{field_name} must not use nested quantifiers. {_REGEX_GUIDANCE}"
            raise ValueError(msg)
        _validate_regex_nodes(
            subpattern,
            inside_repeat=inside_repeat or max_repeat > 1,
            ignore_case=ignore_case,
            field_name=field_name,
        )
    elif op == re_parser.BRANCH:
        _, branches = cast("tuple[object, list[Iterable[tuple[object, object]]]]", av)
        for branch in branches:
            _validate_regex_nodes(branch, inside_repeat=inside_repeat, ignore_case=ignore_case, field_name=field_name)
        if inside_repeat:
            _validate_quantified_branches(branches, ignore_case=ignore_case, field_name=field_name)
    elif op == re_parser.SUBPATTERN:
        _, add_flags, del_flags, subpattern = cast("tuple[object, int, int, Iterable[tuple[object, object]]]", av)
        next_ignore_case = (ignore_case or bool(add_flags & re.IGNORECASE)) and not bool(del_flags & re.IGNORECASE)
        _validate_regex_nodes(subpattern, inside_repeat=inside_repeat, ignore_case=next_ignore_case, field_name=field_name)
    elif op == re_parser.ATOMIC_GROUP:
        _validate_regex_nodes(
            cast("Iterable[tuple[object, object]]", av),
            inside_repeat=inside_repeat,
            ignore_case=ignore_case,
            field_name=field_name,
        )


def _validate_regex_nodes(
    nodes: Iterable[tuple[object, object]],
    *,
    inside_repeat: bool,
    ignore_case: bool,
    field_name: str,
) -> None:
    """Walk a parsed regex AST and reject constructs prone to catastrophic backtracking."""
    for op, av in nodes:
        _validate_regex_node(op, av, inside_repeat=inside_repeat, ignore_case=ignore_case, field_name=field_name)


def _validate_regex_safety(pattern: str, *, flags: int, field_name: str) -> None:
    """Enforce length and complexity limits on a caller-supplied regex pattern."""
    if len(pattern) > MAX_ITEM_REGEX_LENGTH:
        msg = f"{field_name} must be at most {MAX_ITEM_REGEX_LENGTH} characters. {_REGEX_GUIDANCE}"
        raise ValueError(msg)
    try:
        parsed = re_parser.parse(pattern, flags)
    except re.error as exc:
        msg = f"Invalid {field_name} regular expression: {exc}."
        raise ValueError(msg) from exc
    _validate_regex_nodes(
        parsed,
        inside_repeat=False,
        ignore_case=bool(parsed.state.flags & re.IGNORECASE),
        field_name=field_name,
    )


def validate_item_regex(pattern: str | None) -> str | None:
    """Validate an optional item_regex tool parameter for length and backtracking safety."""
    if pattern is None:
        return None
    if not pattern.strip():
        msg = "item_regex must not be blank."
        raise ValueError(msg)
    _validate_regex_safety(pattern, flags=0, field_name="item_regex")
    return pattern


def validate_exclude_item_regex(pattern: str | None) -> str | None:
    """Validate an optional exclude_item_regex tool parameter for length and backtracking safety."""
    if pattern is None:
        return None
    if not pattern.strip():
        msg = "exclude_item_regex must not be blank."
        raise ValueError(msg)
    _validate_regex_safety(pattern, flags=0, field_name="exclude_item_regex")
    return pattern


def _regex_predicate(pattern: str, *, case_sensitive: bool, field_name: str) -> ItemPredicate:
    """Compile one regular expression into an item-id predicate."""
    if not pattern.strip():
        msg = f"{field_name} must not be blank."
        raise ValueError(msg)
    flags = 0 if case_sensitive else re.IGNORECASE
    _validate_regex_safety(pattern, flags=flags, field_name=field_name)
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        msg = f"Invalid {field_name} regular expression: {exc}."
        raise ValueError(msg) from exc

    def _matches(item_id: str) -> bool:
        return compiled.search(item_id) is not None

    return _matches


def _selector_tokens(expression: str, *, field_name: str = "item_pattern") -> list[str]:
    """Tokenize a wildcard boolean expression."""
    if len(expression) > MAX_ITEM_PATTERN_LENGTH:
        msg = f"{field_name} must be at most {MAX_ITEM_PATTERN_LENGTH} characters."
        raise ValueError(msg)
    normalized = re.sub(r"\bbut\s+not\b", "and not", expression.strip(), flags=re.IGNORECASE)
    if not normalized:
        msg = f"{field_name} must not be blank."
        raise ValueError(msg)
    tokens: list[str] = []
    for match in _SELECTOR_TOKEN_RE.finditer(normalized):
        tokens.append(match.group(0))
        if len(tokens) > MAX_ITEM_PATTERN_TOKENS:
            msg = f"{field_name} must contain at most {MAX_ITEM_PATTERN_TOKENS} tokens."
            raise ValueError(msg)
    return tokens


def _operator(token: str) -> str | None:
    """Return the normalized operator for a selector token."""
    normalized = token.casefold()
    return normalized if normalized in {"and", "or", "not"} else None


class _WildcardExpressionParser:
    """Parse boolean wildcard expressions into predicates."""

    def __init__(self, tokens: list[str], *, case_sensitive: bool, field_name: str = "item_pattern") -> None:
        self._tokens = tokens
        self._case_sensitive = case_sensitive
        self._field_name = field_name
        self._index = 0
        self._depth = 0

    def parse(self) -> ItemPredicate:
        """Parse all tokens into a predicate."""
        predicate = self._parse_or()
        if self._peek() is not None:
            msg = f"Unexpected token '{self._peek()}' in {self._field_name}."
            raise ValueError(msg)
        return predicate

    def _peek(self) -> str | None:
        if self._index >= len(self._tokens):
            return None
        return self._tokens[self._index]

    def _pop(self) -> str:
        current = self._tokens[self._index]
        self._index += 1
        return current

    def _parse_or(self) -> ItemPredicate:
        predicates = [self._parse_and()]
        while self._peek() is not None and _operator(cast("str", self._peek())) == "or":
            self._pop()
            predicates.append(self._parse_and())
        if len(predicates) == 1:
            return predicates[0]
        return _any_predicates(tuple(predicates))

    def _parse_and(self) -> ItemPredicate:
        predicates = [self._parse_factor()]
        while self._peek() is not None:
            current = cast("str", self._peek())
            operator = _operator(current)
            if current == ")" or operator == "or":
                break
            if operator == "and":
                self._pop()
            predicates.append(self._parse_factor())
        if len(predicates) == 1:
            return predicates[0]
        return _all_predicates(tuple(predicates))

    def _parse_factor(self) -> ItemPredicate:
        negate_count = 0
        while self._peek() is not None and _operator(cast("str", self._peek())) == "not":
            self._pop()
            negate_count += 1
            if self._depth + negate_count > MAX_ITEM_PATTERN_DEPTH:
                msg = f"{self._field_name} exceeds maximum nesting depth of {MAX_ITEM_PATTERN_DEPTH}."
                raise ValueError(msg)

        self._depth += negate_count
        try:
            predicate = self._parse_primary()
        finally:
            self._depth -= negate_count
        return _not_predicate(predicate) if negate_count % 2 == 1 else predicate

    def _parse_primary(self) -> ItemPredicate:
        current = self._peek()
        if current is None:
            msg = f"{self._field_name} ended before a wildcard pattern was provided."
            raise ValueError(msg)
        operator = _operator(current)
        if operator in {"and", "or"}:
            msg = f"Unexpected operator '{current}' in {self._field_name}."
            raise ValueError(msg)
        if current == "(":
            self._pop()
            if self._depth >= MAX_ITEM_PATTERN_DEPTH:
                msg = f"{self._field_name} exceeds maximum nesting depth of {MAX_ITEM_PATTERN_DEPTH}."
                raise ValueError(msg)
            self._depth += 1
            try:
                predicate = self._parse_or()
            finally:
                self._depth -= 1
            if self._peek() != ")":
                msg = f"{self._field_name} has an unmatched '('."
                raise ValueError(msg)
            self._pop()
            return predicate
        if current == ")":
            msg = f"{self._field_name} has an unmatched ')'."
            raise ValueError(msg)
        return _wildcard_predicate(self._pop(), case_sensitive=self._case_sensitive)


def _wildcard_expression_predicate(
    expression: str,
    *,
    case_sensitive: bool,
    field_name: str = "item_pattern",
) -> ItemPredicate:
    """Compile a boolean wildcard selector expression."""
    tokens = _selector_tokens(expression, field_name=field_name)
    if not tokens:
        msg = f"{field_name} must contain at least one wildcard pattern."
        raise ValueError(msg)
    return _WildcardExpressionParser(tokens, case_sensitive=case_sensitive, field_name=field_name).parse()


def _build_item_filter(
    *,
    item_id: str | None,
    item_pattern: str | None,
    item_regex: str | None,
    exclude_item_pattern: str | None,
    exclude_item_regex: str | None,
    case_sensitive: bool,
) -> tuple[ItemPredicate, dict[str, Any]]:
    """Build an item-id predicate and JSON-friendly selector metadata."""
    non_exact_filter = any((item_pattern, item_regex, exclude_item_pattern, exclude_item_regex))
    if item_id is not None and non_exact_filter:
        msg = "item_id cannot be combined with item_pattern, item_regex, exclude_item_pattern, or exclude_item_regex."
        raise ValueError(msg)

    if item_id is not None:
        return (
            _exact_predicate(item_id),
            {
                "mode": "exact",
                "item_id": item_id,
                "case_sensitive": True,
            },
        )

    include_predicates: list[ItemPredicate] = []
    exclude_predicates: list[ItemPredicate] = []
    details: dict[str, Any] = {
        "mode": "all",
        "case_sensitive": case_sensitive,
    }

    if item_pattern is not None:
        include_predicates.append(
            _wildcard_expression_predicate(item_pattern, case_sensitive=case_sensitive, field_name="item_pattern")
        )
        details["mode"] = "filtered"
        details["item_pattern"] = item_pattern
    if item_regex is not None:
        include_predicates.append(_regex_predicate(item_regex, case_sensitive=case_sensitive, field_name="item_regex"))
        details["mode"] = "filtered"
        details["item_regex"] = item_regex
    if exclude_item_pattern is not None:
        exclude_predicates.append(
            _wildcard_expression_predicate(
                exclude_item_pattern,
                case_sensitive=case_sensitive,
                field_name="exclude_item_pattern",
            )
        )
        details["mode"] = "filtered"
        details["exclude_item_pattern"] = exclude_item_pattern
    if exclude_item_regex is not None:
        exclude_predicates.append(
            _regex_predicate(exclude_item_regex, case_sensitive=case_sensitive, field_name="exclude_item_regex")
        )
        details["mode"] = "filtered"
        details["exclude_item_regex"] = exclude_item_regex

    def _matches(candidate_item_id: str) -> bool:
        included = all(predicate(candidate_item_id) for predicate in include_predicates) if include_predicates else True
        excluded = any(predicate(candidate_item_id) for predicate in exclude_predicates)
        return included and not excluded

    return _matches, details


def _filter_indexed_items(
    indexed: dict[str, dict[str, Any]],
    predicate: ItemPredicate,
) -> dict[str, dict[str, Any]]:
    """Return indexed items whose IDs match the selector predicate."""
    return {item_id: item for item_id, item in indexed.items() if predicate(item_id)}


def _selection_warnings(selection: dict[str, Any], *, matched_count: int) -> list[str]:
    """Return warnings for surprising item-selection outcomes."""
    if selection["mode"] != "all" and matched_count == 0:
        return ["No items matched the requested item filters."]
    return []


def _diff_paths(source: JsonValue, target: JsonValue, *, prefix: str = "") -> list[str]:  # ruff: ignore[complex-structure]
    """Return a bounded list of differing paths between two payloads."""
    if source == target:
        return []

    if isinstance(source, dict) and isinstance(target, dict):
        source_dict = source
        target_dict = target
        diffs: list[str] = []
        for key in sorted(set(source_dict) | set(target_dict)):
            if len(diffs) >= _MAX_DIFF_PATHS:
                break
            child = join_path(prefix, str(key))
            if key not in source_dict or key not in target_dict:
                diffs.append(child)
                continue
            diffs.extend(_diff_paths(source_dict[key], target_dict[key], prefix=child))
            if len(diffs) >= _MAX_DIFF_PATHS:
                break
        return diffs[:_MAX_DIFF_PATHS]

    if isinstance(source, list) and isinstance(target, list):
        source_list = source
        target_list = target
        if len(source_list) != len(target_list):
            return [join_path(prefix, "length")]
        diffs: list[str] = []
        for index, (left, right) in enumerate(zip(source_list, target_list, strict=False)):
            if len(diffs) >= _MAX_DIFF_PATHS:
                break
            diffs.extend(_diff_paths(left, right, prefix=f"{prefix}[{index}]"))
        return diffs[:_MAX_DIFF_PATHS]

    return [prefix or "$"]


def _semantic_change_summary(  # ruff: ignore[complex-structure]
    kind: CompareKind,
    source_item: dict[str, Any],
    target_item: dict[str, Any],
) -> dict[str, Any]:
    """Classify bounded config-path previews as added, changed, or removed."""
    source = cast("JsonValue", _canonical_compare_payload(kind, source_item))
    target = cast("JsonValue", _canonical_compare_payload(kind, target_item))
    paths: dict[str, list[str]] = {"added": [], "changed": [], "removed": []}
    counts = {"added": 0, "changed": 0, "removed": 0}

    def record(change_type: Literal["added", "changed", "removed"], path: str) -> None:
        counts[change_type] += 1
        if sum(len(items) for items in paths.values()) < _MAX_DIFF_PATHS:
            paths[change_type].append(path or "$")

    def walk(source_value: JsonValue, target_value: JsonValue, *, prefix: str = "") -> None:
        if source_value == target_value:
            return
        if isinstance(source_value, dict) and isinstance(target_value, dict):
            for key in sorted(set(source_value) | set(target_value)):
                child = join_path(prefix, str(key))
                if key not in target_value:
                    record("added", child)
                elif key not in source_value:
                    record("removed", child)
                else:
                    walk(source_value[key], target_value[key], prefix=child)
            return
        if isinstance(source_value, list) and isinstance(target_value, list):
            if len(source_value) != len(target_value):
                record("changed", join_path(prefix, "length"))
                return
            for index, (source_child, target_child) in enumerate(zip(source_value, target_value, strict=True)):
                walk(source_child, target_child, prefix=f"{prefix}[{index}]")
            return
        record("changed", prefix)

    walk(source, target)
    total_count = sum(counts.values())
    return {
        "added_count": counts["added"],
        "added_paths": paths["added"],
        "changed_count": counts["changed"],
        "changed_paths": paths["changed"],
        "removed_count": counts["removed"],
        "removed_paths": paths["removed"],
        "total_count": total_count,
        "paths_truncated": total_count > sum(len(items) for items in paths.values()),
    }


async def _resolve_group_selector(
    resolved: ResolvedControlPlane,
    *,
    selector: str | None,
    product: ProductsCore | None,
) -> ResolvedGroupSelector:
    """Resolve a source or target group selector into a stable group id."""
    if selector is None:
        msg = "A group selector is required for group-scoped resources."
        raise ValueError(msg)

    normalized_selector = selector.strip()
    if not normalized_selector:
        msg = "Group selectors must not be blank."
        raise ValueError(msg)

    if product is None:
        return ResolvedGroupSelector(
            selector=selector,
            group_id=normalized_selector,
            matched_by="passthrough",
        )

    groups = await list_resource(
        resolved.client,
        "groups",
        timeout_ms=resolved.config.timeout_ms,
        product=product,
    )
    matched = select_group_match(
        groups,
        selector=normalized_selector,
        server_name=resolved.server_name,
        product=product,
    )
    if matched is None:
        msg = f"Could not resolve group selector '{selector}' on server '{resolved.server_name}' for product '{product.value}'."
        raise ValueError(msg)

    group, matched_by = matched
    group_id = extract_item_id(group)
    if group_id is None:
        msg = (
            f"Resolved group selector '{selector}' on server '{resolved.server_name}' "
            "but the matching group did not include an id."
        )
        raise ValueError(msg)

    return ResolvedGroupSelector(
        selector=selector,
        group_id=group_id,
        matched_by=matched_by,
        name=normalize_group_text(group.get("name")),
        description=normalize_group_text(group.get("description")),
    )


def _canonical_compare_payload(kind: CompareKind, item: dict[str, Any]) -> dict[str, Any]:
    """Return the payload shape used for sync comparisons."""
    if kind == "raw":
        return item
    payload = canonicalize_resource_item(kind, item)
    payload.pop("status", None)
    return payload


def _compare_items(
    kind: CompareKind,
    item_id: str,
    source_item: dict[str, Any] | None,
    target_item: dict[str, Any] | None,
    *,
    include_payloads: bool | Literal["different"] = False,
) -> dict[str, Any]:
    """Compare source and target items and return a JSON-friendly diff summary."""
    if source_item is None and target_item is None:
        return {
            "item_id": item_id,
            "status": "missing_on_both",
            "differing_paths": [],
        }
    if source_item is None:
        return {
            "item_id": item_id,
            "status": "missing_on_source",
            "differing_paths": [],
        }
    if target_item is None:
        return {
            "item_id": item_id,
            "status": "missing_on_target",
            "differing_paths": [],
        }

    source_payload = _canonical_compare_payload(kind, source_item)
    target_payload = _canonical_compare_payload(kind, target_item)
    differing_paths = _diff_paths(source_payload, target_payload)
    result: dict[str, Any] = {
        "item_id": item_id,
        "status": "in_sync" if not differing_paths else "different",
        "differing_paths": differing_paths,
    }
    # The internal diff-only mode feeds validate_config_objects. A redacted
    # container (e.g. auth) can hide functional changes in its children.
    if include_payloads == "different" and differing_paths and kind != "raw":
        result["semantic_comparison"] = compare_config_objects(kind, source_payload, target_payload)
    if include_payloads is True or (include_payloads == "different" and differing_paths):
        result["source"] = redact_sensitive_values(source_payload)
        result["target"] = redact_sensitive_values(target_payload)
    return result


def _estimate_json_size_bytes(payload: dict[str, Any]) -> int:
    """Estimate the UTF-8 encoded JSON payload size for a response."""
    return len(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _strip_validation_payloads(item: dict[str, Any]) -> dict[str, Any]:
    """Remove source and target payloads from a validation item result."""
    stripped = dict(item)
    stripped.pop("source", None)
    stripped.pop("target", None)
    return stripped


def _summarize_validation_item(item: dict[str, Any]) -> dict[str, Any]:
    """Project a validation item into its smallest useful summary shape."""
    if "semantic_comparison" in item:
        comparison = item["semantic_comparison"]
        # The example paths can be large. Keep the decision and complete
        # counts even after dropping both payloads and the path previews.
        return {
            "item_id": item["item_id"],
            "status": item["status"],
            "semantic_comparison": {
                "status": comparison["status"],
                "difference_counts": comparison["difference_counts"],
                "differences_truncated": True,
                "functional_differences": [],
                "identity_differences": [],
                "volatile_differences": [],
            },
        }
    return {
        "item_id": item["item_id"],
        "status": item["status"],
        "differing_paths": item.get("differing_paths", []),
    }


def _find_fitting_validation_item_count(
    base_response: dict[str, Any],
    items: list[dict[str, Any]],
    warnings: list[str],
) -> int:
    """Find the largest item prefix that fits within the MCP response size budget."""
    total_items = len(items)
    low = 0
    high = total_items
    while low < high:
        mid = (low + high + 1) // 2
        candidate = {
            **base_response,
            "items": items[:mid],
            "response_truncated": True,
            "returned_item_count": mid,
            "omitted_item_count": total_items - mid,
            "warnings": [
                *warnings,
                f"Returned {mid} of {total_items} validation item results to stay within MCP response limits.",
            ],
        }
        if _estimate_json_size_bytes(candidate) <= _MAX_VALIDATE_RESPONSE_BYTES:
            low = mid
        else:
            high = mid - 1
    return low


def _apply_validate_response_limit(response: dict[str, Any]) -> dict[str, Any]:
    """Shrink validation responses when needed to stay within MCP payload limits."""
    items = cast("list[dict[str, Any]]", response.get("items", []))
    if not items:
        return response

    adjusted = dict(response)
    adjusted_items = [dict(item) for item in items]
    adjusted["items"] = adjusted_items
    warnings = [warning for warning in adjusted.get("warnings", []) if isinstance(warning, str)]

    if _estimate_json_size_bytes(adjusted) <= _MAX_VALIDATE_RESPONSE_BYTES:
        return adjusted

    if any("source" in item or "target" in item for item in adjusted_items):
        adjusted_items = [_strip_validation_payloads(item) for item in adjusted_items]
        adjusted["items"] = adjusted_items
        warnings.append("Omitted per-item source and target payloads to stay within MCP response limits.")
        if _estimate_json_size_bytes(adjusted) <= _MAX_VALIDATE_RESPONSE_BYTES:
            adjusted["warnings"] = warnings
            return adjusted

    summarized_items = [_summarize_validation_item(item) for item in adjusted_items]
    if summarized_items != adjusted_items:
        adjusted_items = summarized_items
        adjusted["items"] = adjusted_items
        warnings.append("Reduced validation item details to summary fields to stay within MCP response limits.")
        if _estimate_json_size_bytes(adjusted) <= _MAX_VALIDATE_RESPONSE_BYTES:
            adjusted["warnings"] = warnings
            return adjusted

    base_response = {key: value for key, value in adjusted.items() if key != "items"}
    total_items = len(adjusted_items)
    kept_count = _find_fitting_validation_item_count(base_response, adjusted_items, warnings)
    truncated_items = adjusted_items[:kept_count]

    omitted_item_count = total_items - len(truncated_items)
    adjusted["items"] = truncated_items
    adjusted["response_truncated"] = omitted_item_count > 0
    adjusted["returned_item_count"] = len(truncated_items)
    adjusted["omitted_item_count"] = omitted_item_count
    if omitted_item_count > 0:
        warnings.append(
            f"Returned {len(truncated_items)} of {total_items} validation item results to stay within MCP response limits."
        )
    adjusted["warnings"] = warnings
    return adjusted


def _serialize_copy_error(exc: Exception) -> dict[str, Any]:
    """Project an exception into a stable, sanitized, JSON-friendly error payload."""
    error: dict[str, Any] = {
        "type": type(exc).__name__,
        "message": exception_detail(exc),
    }
    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int):
        error["status_code"] = status_code
    elif isinstance(exc, httpx.HTTPStatusError):
        error["status_code"] = exc.response.status_code
    return error


def _build_failed_copy_result(
    item_id: str,
    *,
    attempted_action: str,
    exc: Exception,
) -> dict[str, Any]:
    """Build a per-item copy failure result without aborting the batch."""
    return {
        "item_id": item_id,
        "action": "failed",
        "attempted_action": attempted_action,
        "error": _serialize_copy_error(exc),
    }


def _require_resolved_target_group_id(group_id: str | None) -> str:
    """Return the resolved target group id or raise a clear configuration error."""
    if group_id is None:
        msg = "Unable to append routes because the resolved target group id is missing."
        raise ValueError(msg)
    return group_id


async def _maybe_get_item(
    resolved: ResolvedControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    hydrate_lookup_content: bool = False,
) -> dict[str, Any] | None:
    """Fetch one item and return ``None`` on HTTP 404."""
    try:
        return await get_resource(
            resolved.client,
            kind,
            item_id=item_id,
            timeout_ms=resolved.config.timeout_ms,
            product=product,
            group_id=group_id,
            security=await resolve_optional_security(resolved),
            hydrate_lookup_content=hydrate_lookup_content,
        )
    except CriblControlPlaneError as exc:
        if exc.status_code == HTTP_NOT_FOUND:
            return None
        raise
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == HTTP_NOT_FOUND:
            return None
        raise


def _index_items(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index serialized items by id, skipping entries without a stable identifier."""
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        item_id = extract_item_id(item)
        if item_id:
            indexed[item_id] = item
    return indexed


def _copy_plan_snapshot(kind: ResourceKind, item: dict[str, Any]) -> dict[str, Any]:
    """Return write-relevant config state for copy-plan drift detection."""
    return _canonical_compare_payload(kind, item)


async def _list_scope_items(
    resolved: ResolvedControlPlane,
    kind: ResourceKind,
    *,
    product: ProductsCore | None = None,
    group_id: str | None = None,
) -> list[dict[str, Any]]:
    """List items for one resolved control plane using fresh security."""
    return await list_resource(
        resolved.client,
        kind,
        timeout_ms=resolved.config.timeout_ms,
        product=product,
        group_id=group_id,
        security=await resolve_optional_security(resolved),
    )


async def _get_scope_item(
    resolved: ResolvedControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    hydrate_lookup_content: bool = False,
) -> dict[str, Any]:
    """Fetch one item for a resolved control plane using fresh security."""
    return await get_resource(
        resolved.client,
        kind,
        item_id=item_id,
        timeout_ms=resolved.config.timeout_ms,
        product=product,
        group_id=group_id,
        security=await resolve_optional_security(resolved),
        hydrate_lookup_content=hydrate_lookup_content,
    )


async def _inspect_target_item_for_plan(
    target: ResolvedControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    product: ProductsCore | None = None,
    group_id: str | None = None,
) -> tuple[dict[str, Any] | None, Exception | None]:
    """Fetch one target item for planning, capturing read errors for the reviewed plan."""
    try:
        item = await _maybe_get_item(
            target,
            kind,
            item_id=item_id,
            product=product,
            group_id=group_id,
            hydrate_lookup_content=kind == "lookups",
        )
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - include target read failures in the reviewed plan
        return None, exc
    return item, None


async def _list_target_items_for_plan(
    target: ResolvedControlPlane,
    kind: ResourceKind,
    *,
    product: ProductsCore | None = None,
    group_id: str | None = None,
) -> tuple[list[dict[str, Any]] | None, Exception | None]:
    """List target items for batch planning without hydrating lookup bodies, capturing read errors."""
    try:
        items = await _list_scope_items(
            target,
            kind,
            product=product,
            group_id=group_id,
        )
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - include target read failures in the reviewed plan
        return None, exc
    return items, None


def _plan_copy_item(
    kind: ResourceKind,
    spec: ResourceSpec,
    *,
    item_id: str,
    source_item: dict[str, Any],
    target_item: dict[str, Any] | None,
    overwrite: bool,
    append_routes: bool,
) -> dict[str, Any]:
    """Compute the dry-run plan entry for one source/target item pair."""
    if target_item is None:
        if spec.supports("create"):
            return {"item_id": item_id, "action": "would_create"}
        reason = (
            "Routes require an existing target route set before they can be updated or appended."
            if kind == "routes" and spec.supports("update")
            else f"Create is not supported for resource kind '{kind}'."
        )
        return {"item_id": item_id, "action": "unsupported", "reason": reason}
    if not overwrite:
        return {
            "item_id": item_id,
            "action": "would_skip",
            "reason": "Target item already exists and overwrite is disabled.",
        }
    if kind == "routes" and append_routes:
        return {"item_id": item_id, "action": "would_append"}

    comparison = _compare_items(kind, item_id, source_item, target_item)
    if comparison["status"] == "in_sync":
        return {
            "item_id": item_id,
            "action": "would_skip",
            "reason": "Target item is already semantically in sync.",
        }
    return {
        "item_id": item_id,
        "action": "would_update",
        "semantic_changes": _semantic_change_summary(kind, source_item, target_item),
    }


async def _group_update_payload(
    target: ResolvedControlPlane,
    product: ProductsCore | None,
    item_id: str,
    source_item: dict[str, Any],
    target_item: dict[str, Any] | None,
    *,
    from_list: bool,
) -> dict[str, Any]:
    """A list can omit managed state. Refresh batch targets before complete PATCHes."""
    if target_item is None or target_item.get("id") != item_id:
        msg = "Missing or unexpected target group for update."
        raise ValueError(msg)
    if from_list:
        current = await _get_scope_item(target, "groups", item_id=item_id, product=product)
        if _compare_items("groups", item_id, target_item, current)["status"] != "in_sync":
            msg = "Target group settings changed after review."
            raise ValueError(msg)
        target_item = current
    return group_copy_payload(source_item, target_item)


async def _execute_copy_inspection(
    inspection: CopyInspection,
    *,
    target: ResolvedControlPlane,
    kind: ResourceKind,
    product: ProductsCore | None,
    resolved_target_group_id: str | None,
    from_list: bool = False,
) -> dict[str, Any]:
    """Execute one planned copy mutation with per-item failure isolation."""
    current_item_id, source_item, target_item, plan_result = inspection
    planned_action = plan_result.get("action")
    if planned_action in {"failed", "unsupported"}:
        return plan_result
    if planned_action == "would_skip":
        return {**plan_result, "action": "skipped"}

    attempted_action = str(planned_action).removeprefix("would_")
    try:
        if planned_action == "would_create":
            await create_resource(
                target.client,
                kind,
                item=group_copy_payload(source_item) if kind == "groups" else source_item,
                timeout_ms=target.config.timeout_ms,
                product=product,
                group_id=resolved_target_group_id,
                security=await resolve_optional_security(target),
            )
            action = "created"
        elif planned_action == "would_append":
            await append_resource(
                target.client,
                kind,
                item_id=current_item_id,
                item=source_item,
                timeout_ms=target.config.timeout_ms,
                group_id=_require_resolved_target_group_id(resolved_target_group_id),
                security=await resolve_optional_security(target),
            )
            action = "appended"
        else:
            update_item = (
                await _group_update_payload(target, product, current_item_id, source_item, target_item, from_list=from_list)
                if kind == "groups"
                else source_item
            )
            await update_resource(
                target.client,
                kind,
                item_id=current_item_id,
                item=update_item,
                timeout_ms=target.config.timeout_ms,
                product=product,
                group_id=resolved_target_group_id,
                security=await resolve_optional_security(target),
            )
            action = "updated"
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - accumulate per-item failures in batch copy results
        return _build_failed_copy_result(current_item_id, attempted_action=attempted_action, exc=exc)

    result: dict[str, Any] = {"item_id": current_item_id, "action": action}
    semantic_changes = plan_result.get("semantic_changes")
    if isinstance(semantic_changes, dict):
        result["semantic_changes"] = semantic_changes
    return result


@dataclass(frozen=True, slots=True)
class _SyncScopeContext:
    """Resolved connection, filter, and group scope for a sync operation."""

    kind: ResourceKind
    spec: ResourceSpec
    source: ResolvedControlPlane
    target: ResolvedControlPlane
    product: ProductsCore | None
    source_group_selector: str | None
    target_group_selector: str | None
    resolved_source_group_id: str | None
    resolved_target_group_id: str | None
    source_group: ResolvedGroupSelector | None
    target_group: ResolvedGroupSelector | None
    item_filter: ItemPredicate
    item_selection: dict[str, Any]


@asynccontextmanager
async def _open_sync_scope(
    kind: ResourceKind,
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore | None,
    group_id: str | None,
    target_group_id: str | None,
    item_id: str | None,
    item_pattern: str | None,
    item_regex: str | None,
    exclude_item_pattern: str | None,
    exclude_item_regex: str | None,
    case_sensitive: bool,
    resolved_groups: tuple[ResolvedGroupSelector, ResolvedGroupSelector] | None = None,
    server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane] | None = None,
) -> AsyncGenerator[_SyncScopeContext]:
    """Resolve resource spec, item filters, server connections, and group selectors."""
    spec = get_resource_spec(kind)
    effective_target_group = target_group_id or group_id
    item_filter, item_selection = _build_item_filter(
        item_id=item_id,
        item_pattern=item_pattern,
        item_regex=item_regex,
        exclude_item_pattern=exclude_item_pattern,
        exclude_item_regex=exclude_item_regex,
        case_sensitive=case_sensitive,
    )

    pair_cm = nullcontext(server_pair) if server_pair is not None else connect_server_pair(source_server, target_server)
    async with pair_cm as (source, target):
        source_group = None
        target_group = None
        resolved_source_group_id = group_id
        resolved_target_group_id = effective_target_group
        if spec.scope == "group":
            source_group, target_group = resolved_groups or await asyncio.gather(
                _resolve_group_selector(source, selector=group_id, product=product),
                _resolve_group_selector(target, selector=effective_target_group, product=product),
            )
            resolved_source_group_id = source_group.group_id
            resolved_target_group_id = target_group.group_id

        yield _SyncScopeContext(
            kind=kind,
            spec=spec,
            source=source,
            target=target,
            product=product,
            source_group_selector=group_id,
            target_group_selector=effective_target_group,
            resolved_source_group_id=resolved_source_group_id,
            resolved_target_group_id=resolved_target_group_id,
            source_group=source_group,
            target_group=target_group,
            item_filter=item_filter,
            item_selection=item_selection,
        )


async def _hydrate_selected_lookups(
    scope: _SyncScopeContext,
    item_ids: Iterable[str],
    *,
    source: dict[str, dict[str, Any]] | None = None,
    target: dict[str, dict[str, Any]],
    retain_source: bool = False,
    errors: dict[str, Exception] | None = None,
) -> None:
    """Read just the selected files, sharing one concurrency limit across both Leaders."""

    async def _download(
        resolved: ResolvedControlPlane,
        group_id: str | None,
        index: dict[str, dict[str, Any]],
        item_id: str,
        *,
        retain: bool,
    ) -> None:
        try:
            index[item_id] = await _hydrate_lookup_content(
                resolved.client,
                item=index[item_id],
                group_id=group_id,
                security=await resolve_security(resolved),
                timeout_ms=resolved.config.timeout_ms,
                retain_content=retain,
            )
        except Exception as exc:
            if errors is None:
                raise
            errors[item_id] = exc

    downloads: list[Awaitable[None]] = []
    for item_id in item_ids:
        if source is not None and item_id in source:
            downloads.append(_download(scope.source, scope.resolved_source_group_id, source, item_id, retain=retain_source))
        if item_id in target:
            downloads.append(_download(scope.target, scope.resolved_target_group_id, target, item_id, retain=False))
    await gather_bounded(downloads)


def _build_sync_response_metadata(
    scope: _SyncScopeContext,
    *,
    matched_count: int,
    include_config_scope: bool = False,
) -> dict[str, Any]:
    """Build common response metadata for sync validation and copy payloads."""
    metadata: dict[str, Any] = {
        "resource_kind": scope.kind,
        "scope": scope.spec.scope,
    }
    if include_config_scope:
        metadata["config_scope"] = "effective" if scope.spec.scope == "group" else "leader"
    metadata.update(
        {
            "source_server": scope.source.server_name,
            "target_server": scope.target.server_name,
            "product": scope.product.value if scope.product else None,
            "source_group_selector": scope.source_group_selector,
            "target_group_selector": scope.target_group_selector,
            "group_id": scope.resolved_source_group_id,
            "target_group_id": scope.resolved_target_group_id,
            "source_group": scope.source_group.as_dict() if scope.source_group else None,
            "target_group": scope.target_group.as_dict() if scope.target_group else None,
            "item_selection": scope.item_selection,
            "matched_count": matched_count,
        }
    )
    return metadata


async def validate_resource_sync(
    kind: ResourceKind,
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    target_group_id: str | None = None,
    item_id: str | None = None,
    item_pattern: str | None = None,
    item_regex: str | None = None,
    exclude_item_pattern: str | None = None,
    exclude_item_regex: str | None = None,
    case_sensitive: bool = False,
    include_payloads: bool | Literal["different"] = False,
    _resolved_groups: tuple[ResolvedGroupSelector, ResolvedGroupSelector] | None = None,
    _server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane] | None = None,
) -> dict[str, Any]:
    """Validate whether two leaders are in sync for a resource scope."""
    async with _open_sync_scope(
        kind,
        source_server,
        target_server,
        product=product,
        group_id=group_id,
        target_group_id=target_group_id,
        item_id=item_id,
        item_pattern=item_pattern,
        item_regex=item_regex,
        exclude_item_pattern=exclude_item_pattern,
        exclude_item_regex=exclude_item_regex,
        case_sensitive=case_sensitive,
        resolved_groups=_resolved_groups,
        server_pair=_server_pair,
    ) as scope:
        if item_id is not None:
            source_item, target_item = await asyncio.gather(
                _maybe_get_item(
                    scope.source,
                    kind,
                    item_id=item_id,
                    product=product,
                    group_id=scope.resolved_source_group_id,
                    hydrate_lookup_content=kind == "lookups",
                ),
                _maybe_get_item(
                    scope.target,
                    kind,
                    item_id=item_id,
                    product=product,
                    group_id=scope.resolved_target_group_id,
                    hydrate_lookup_content=kind == "lookups",
                ),
            )
            item_result = _compare_items(
                kind,
                item_id,
                source_item,
                target_item,
                include_payloads=include_payloads,
            )
            return _apply_validate_response_limit(
                {
                    **_build_sync_response_metadata(scope, matched_count=1, include_config_scope=True),
                    "in_sync": item_result["status"] == "in_sync",
                    "items": [item_result],
                }
            )

        source_items, target_items = await asyncio.gather(
            _list_scope_items(
                scope.source,
                kind,
                product=product,
                group_id=scope.resolved_source_group_id,
            ),
            _list_scope_items(
                scope.target,
                kind,
                product=product,
                group_id=scope.resolved_target_group_id,
            ),
        )
        source_index = _index_items(source_items)
        target_index = _index_items(target_items)
        compared_ids = sorted(item_id for item_id in set(source_index) | set(target_index) if scope.item_filter(item_id))

        if kind == "lookups":
            await _hydrate_selected_lookups(
                scope,
                (key for key in compared_ids if key in source_index and key in target_index),
                source=source_index,
                target=target_index,
            )

        results = [
            _compare_items(
                kind,
                compared_id,
                source_index.get(compared_id),
                target_index.get(compared_id),
                include_payloads=include_payloads,
            )
            for compared_id in compared_ids
        ]

        response: dict[str, Any] = {
            **_build_sync_response_metadata(scope, matched_count=len(compared_ids), include_config_scope=True),
            "in_sync": all(result["status"] == "in_sync" for result in results),
            "counts": {
                "source": sum(compared_id in source_index for compared_id in compared_ids),
                "target": sum(compared_id in target_index for compared_id in compared_ids),
                "in_sync": sum(result["status"] == "in_sync" for result in results),
                "different": sum(result["status"] == "different" for result in results),
                "missing_on_source": sum(result["status"] == "missing_on_source" for result in results),
                "missing_on_target": sum(result["status"] == "missing_on_target" for result in results),
            },
            "items": results,
        }
        warnings = _selection_warnings(scope.item_selection, matched_count=len(compared_ids))
        if warnings:
            response["warnings"] = warnings
        return _apply_validate_response_limit(response)


async def copy_resource_config(  # ruff: ignore[complex-structure, too-many-branches, too-many-statements]
    kind: ResourceKind,
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    target_group_id: str | None = None,
    item_id: str | None = None,
    item_pattern: str | None = None,
    item_regex: str | None = None,
    exclude_item_pattern: str | None = None,
    exclude_item_regex: str | None = None,
    case_sensitive: bool = False,
    overwrite: bool = True,
    validate_after: bool = True,
    append_routes: bool = False,
    dry_run: bool = False,
    expected_plan_sha256: str | None = None,
    _resolved_groups: tuple[ResolvedGroupSelector, ResolvedGroupSelector] | None = None,
    _server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane] | None = None,
) -> dict[str, Any]:
    """Copy one or more configs from a source leader to a target leader.

    Exposed callers should first request a dry-run and then return its
    ``plan_sha256`` for execution. Internal aggregate workflows may omit the
    digest while they retain their existing orchestration semantics.
    """
    async with _open_sync_scope(
        kind,
        source_server,
        target_server,
        product=product,
        group_id=group_id,
        target_group_id=target_group_id,
        item_id=item_id,
        item_pattern=item_pattern,
        item_regex=item_regex,
        exclude_item_pattern=exclude_item_pattern,
        exclude_item_regex=exclude_item_regex,
        case_sensitive=case_sensitive,
        resolved_groups=_resolved_groups,
        server_pair=_server_pair,
    ) as scope:
        target_items_by_id: dict[str, dict[str, Any]] = {}
        target_read_error: Exception | None = None
        lookup_errors: dict[str, Exception] = {}
        if item_id is not None:
            source_item, (single_target_item, target_read_error) = await asyncio.gather(
                _get_scope_item(
                    scope.source,
                    kind,
                    item_id=item_id,
                    product=product,
                    group_id=scope.resolved_source_group_id,
                    hydrate_lookup_content=kind == "lookups",
                ),
                _inspect_target_item_for_plan(
                    scope.target,
                    kind,
                    item_id=item_id,
                    product=product,
                    group_id=scope.resolved_target_group_id,
                ),
            )
            source_items = {item_id: source_item}
            if single_target_item is not None:
                target_items_by_id[item_id] = single_target_item
        else:
            raw_source_items, (raw_target_items, target_read_error) = await asyncio.gather(
                _list_scope_items(
                    scope.source,
                    kind,
                    product=product,
                    group_id=scope.resolved_source_group_id,
                ),
                _list_target_items_for_plan(
                    scope.target,
                    kind,
                    product=product,
                    group_id=scope.resolved_target_group_id,
                ),
            )
            source_items = _filter_indexed_items(_index_items(raw_source_items), scope.item_filter)
            if raw_target_items is not None:
                target_items_by_id = _index_items(raw_target_items)
            if kind == "lookups" and target_read_error is None:
                await _hydrate_selected_lookups(
                    scope,
                    source_items,
                    source=source_items,
                    target=target_items_by_id,
                    retain_source=not dry_run,
                    errors=lookup_errors,
                )

        inspections: list[CopyInspection] = []
        plan_items: list[dict[str, Any]] = []
        for current_item_id, source_item in source_items.items():
            target_item: dict[str, Any] | None = None
            if current_item_id in lookup_errors:
                plan_result = _build_failed_copy_result(
                    current_item_id, attempted_action="download_lookup", exc=lookup_errors[current_item_id]
                )
            elif target_read_error is not None:
                plan_result = _build_failed_copy_result(
                    current_item_id,
                    attempted_action="inspect_target",
                    exc=target_read_error,
                )
            else:
                target_item = target_items_by_id.get(current_item_id)
                plan_result = _plan_copy_item(
                    kind,
                    scope.spec,
                    item_id=current_item_id,
                    source_item=source_item,
                    target_item=target_item,
                    overwrite=overwrite,
                    append_routes=append_routes,
                )

            inspections.append((current_item_id, source_item, target_item, plan_result))
            plan_items.append(
                {
                    **plan_result,
                    "source_sha256": canonical_json_digest(_copy_plan_snapshot(kind, source_item)),
                    "target_sha256": (
                        canonical_json_digest(_copy_plan_snapshot(kind, target_item)) if target_item is not None else None
                    ),
                }
            )

        response_base: dict[str, Any] = {
            **_build_sync_response_metadata(scope, matched_count=len(source_items)),
            "overwrite": overwrite,
            "validate_after": validate_after,
            "append_routes": append_routes,
        }
        stable_plan_items = sorted(plan_items, key=lambda result: str(result["item_id"]))
        plan_sha256 = canonical_json_digest({**response_base, "items": stable_plan_items})

        if dry_run:
            response: dict[str, Any] = {
                **response_base,
                "dry_run": True,
                "plan_sha256": plan_sha256,
                "copied_count": 0,
                "created_count": 0,
                "updated_count": 0,
                "appended_count": 0,
                "skipped_count": sum(result.get("action") == "would_skip" for result in plan_items),
                "unsupported_count": sum(result.get("action") == "unsupported" for result in plan_items),
                "failed_count": sum(result.get("action") == "failed" for result in plan_items),
                "planned_count": sum(
                    result.get("action") in {"would_append", "would_create", "would_update"} for result in plan_items
                ),
                "planned_created_count": sum(result.get("action") == "would_create" for result in plan_items),
                "planned_updated_count": sum(result.get("action") == "would_update" for result in plan_items),
                "planned_appended_count": sum(result.get("action") == "would_append" for result in plan_items),
                "planned_skipped_count": sum(result.get("action") == "would_skip" for result in plan_items),
                "items": [plan_result for _, _, _, plan_result in inspections],
            }
            warnings = _selection_warnings(scope.item_selection, matched_count=len(source_items))
            if warnings:
                response["warnings"] = warnings
            return response

        if expected_plan_sha256 is not None and expected_plan_sha256 != plan_sha256:
            msg = (
                f"The reviewed copy plan is stale (expected {expected_plan_sha256}, current {plan_sha256}). "
                "Review a new dry-run plan."
            )
            raise ValueError(msg)

        async def _execute_one(inspection: CopyInspection) -> dict[str, Any]:
            return await _execute_copy_inspection(
                inspection,
                target=scope.target,
                kind=kind,
                product=product,
                resolved_target_group_id=scope.resolved_target_group_id,
                from_list=item_id is None,
            )

        item_results = await gather_bounded(
            (_execute_one(inspection) for inspection in inspections),
            max_concurrency=_DEFAULT_COPY_CONCURRENCY,
        )

        successful_results = [result for result in item_results if result.get("action") in {"appended", "created", "updated"}]
        if validate_after and successful_results:
            validation_errors: dict[str, Exception] = {}
            try:
                if item_id is not None:
                    persisted_target = await _maybe_get_item(
                        scope.target,
                        kind,
                        item_id=item_id,
                        product=product,
                        group_id=scope.resolved_target_group_id,
                        hydrate_lookup_content=kind == "lookups",
                    )
                    target_validation_items = {item_id: persisted_target} if persisted_target is not None else {}
                else:
                    target_validation_items = _index_items(
                        await _list_scope_items(scope.target, kind, product=product, group_id=scope.resolved_target_group_id)
                    )
                    if kind == "lookups":
                        await _hydrate_selected_lookups(
                            scope,
                            (str(result["item_id"]) for result in successful_results),
                            target=target_validation_items,
                            errors=validation_errors,
                        )
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve successful writes even if validation lookup fails
                validation_error = _serialize_copy_error(exc)
                for result in successful_results:
                    result["validation_error"] = validation_error
            else:
                for result in successful_results:
                    current_item_id = str(result["item_id"])
                    if current_item_id in validation_errors:
                        result["validation_error"] = _serialize_copy_error(validation_errors[current_item_id])
                        continue
                    result["validation"] = _compare_items(
                        kind,
                        current_item_id,
                        source_items.get(current_item_id),
                        target_validation_items.get(current_item_id),
                    )

        response = {
            **response_base,
            "dry_run": False,
            "executed_plan_sha256": plan_sha256,
            "copied_count": sum(result.get("action") in {"appended", "created", "updated"} for result in item_results),
            "created_count": sum(result.get("action") == "created" for result in item_results),
            "updated_count": sum(result.get("action") == "updated" for result in item_results),
            "appended_count": sum(result.get("action") == "appended" for result in item_results),
            "skipped_count": sum(result.get("action") == "skipped" for result in item_results),
            "unsupported_count": sum(result.get("action") == "unsupported" for result in item_results),
            "failed_count": sum(result.get("action") == "failed" for result in item_results),
            "items": item_results,
        }
        warnings = _selection_warnings(scope.item_selection, matched_count=len(source_items))
        if warnings:
            response["warnings"] = warnings
        return response


__all__ = [
    "copy_resource_config",
    "validate_resource_sync",
]
