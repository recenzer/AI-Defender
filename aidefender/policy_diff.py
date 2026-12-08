"""Compare the potential rights of two version 1 action guard policies.

Each change describes a region permitted on one side and not the other.
`path` and `excluding` use the action guard's pattern syntax. A `witness` is
one syntactically valid, non-sensitive path in that difference. These are
potential policy rights, independent of file existence, resolution, links,
filesystem permissions, and any separate runtime containment.
"""

from __future__ import annotations

from itertools import chain
from string import ascii_letters, digits

from .guard import Parts, Rule, _parse_policy, _permitted, _relative, _sensitive


class PolicyDiffError(ValueError):
    """A policy is unsupported or could not be compared safely."""


def _display(parts: Parts) -> str:
    return "/".join(parts) or "."


def _pattern(rule: Rule) -> str:
    _, parts, recursive = rule
    if recursive:
        return f"{_display(parts)}/**" if parts else "**"
    return _display(parts)


def _valid_path(action: str, parts: Parts) -> bool:
    return _relative(_display(parts), root=action == "list_directory") == parts


def _covers(outer: Rule, inner: Rule) -> bool:
    outer_action, prefix, recursive = outer
    inner_action, path, inner_recursive = inner
    if outer_action != inner_action:
        return False
    if recursive:
        return path[:len(prefix)] == prefix
    return not inner_recursive and path == prefix


def _canonical_rules(rules: tuple[Rule, ...]) -> tuple[Rule, ...]:
    candidates = set()
    for action, prefix, recursive in rules:
        if _sensitive(prefix):
            continue
        # If a one-character child does not fit the guard's syntax limits,
        # no child can fit. This makes the subtree equivalent to its root.
        has_child = _valid_path(action, (*prefix, "a"))
        candidates.add((action, prefix, recursive and has_child))

    retained: list[Rule] = []
    for rule in sorted(candidates, key=lambda rule: (rule[0], len(rule[1]), rule[1], not rule[2])):
        if not any(_covers(ancestor, rule) for ancestor in retained):
            retained.append(rule)
    return tuple(retained)


def _witness(grant: Rule, opposite: tuple[Rule, ...]) -> str:
    action, prefix, recursive = grant
    if _valid_path(action, prefix) and not _permitted(opposite, action, prefix):
        return _display(prefix)
    if recursive:
        # With no recursive ancestor on the other side, any opposite rule
        # can cover at most one immediate child. Try more distinct names
        # than there are opposite rules. Single characters also work when
        # the prefix leaves only one character before the path length limit.
        alternatives = chain(ascii_letters + digits, (chr(0x4E00 + i) for i in range(len(opposite) + 1)))
        for component in alternatives:
            parts = (*prefix, component)
            if _valid_path(action, parts) and not _permitted(opposite, action, parts):
                return _display(parts)
    raise PolicyDiffError("a policy change could not be compared safely")


def _difference(grants: tuple[Rule, ...], opposite: tuple[Rule, ...]) -> list[dict]:
    result = []
    for grant in grants:
        if any(_covers(existing, grant) for existing in opposite):
            continue
        result.append({
            "action": grant[0],
            "path": _pattern(grant),
            "excluding": sorted(_pattern(other) for other in opposite if _covers(grant, other)),
            "witness": _witness(grant, opposite),
        })
    return result


def compare_policies(before: dict, after: dict) -> dict[str, list[dict]]:
    """Return potential broadened and reduced rights, or reject an invalid input."""
    earlier = _parse_policy(before)
    if earlier is None:
        raise PolicyDiffError("before must be a valid version 1 action guard policy")
    later = _parse_policy(after)
    if later is None:
        raise PolicyDiffError("after must be a valid version 1 action guard policy")
    baseline, candidate = _canonical_rules(earlier), _canonical_rules(later)
    return {
        "broadened": _difference(candidate, baseline),
        "reduced": _difference(baseline, candidate),
    }
