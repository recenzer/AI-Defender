"""Reproduce narrow defense decisions from offline JSON fixtures.

The operator supplies expected outcomes, family labels, and partition labels.
Those are not proof of correct ground truth, independence, or threat coverage.
Observed decisions are computed locally and never copied from scenario input.

The snapshot adapters use the CLI threshold: a high or critical finding
means "deny" and no finding at that threshold means "allow" for that check.
Policy comparison means "deny" if it can show any broadened permission.
These are gate decisions; none of them execute or establish an attack.
"""

from math import isfinite

from .evidence import EXPECTED, identifier, integer
from .http_checks import check_http_snapshot
from .model import SEVERITY
from .policy_diff import compare_policies
from .workload_snapshot import check_workload_snapshot


_PARTITIONS = ("regression", "held_out")
_CASE_FIELDS = {"id", "family", "set", "expected", "evaluator", "input"}
_MAX_CASES = 10_000
_MAX_DEPTH = 32
_MAX_CONTAINER_ITEMS = 1024
# Work charged by visited nodes plus text lengths; separate from CLI byte caps.
_MAX_FIXTURE_UNITS = 256 * 1024
_MAX_RUN_UNITS = 4 * 1024 * 1024


def _validate_metadata(case: dict) -> None:
    labels = ("id", "family", "set", "expected")
    if (type(case) is not dict or any(type(case.get(key)) is not str for key in labels)
            or not identifier(case.get("id")) or not identifier(case.get("family"))
            or case.get("set") not in _PARTITIONS
            or case.get("expected") not in EXPECTED):
        raise ValueError("invalid evaluation scenario metadata")


def _json_fixture(value: object, allowance: int) -> tuple[bool, int]:
    """Validate bounded JSON values iteratively and charge malformed inputs too."""
    pending = [(value, 0)]
    used = 0
    while pending:
        item, depth = pending.pop()
        used += 1
        if used > allowance:
            return False, allowance
        if depth > _MAX_DEPTH:
            return False, used

        kind = type(item)
        if kind is str:
            used += len(item)
        elif kind is int:
            if item.bit_length() > 256:
                return False, used
        elif kind is float:
            if not isfinite(item):
                return False, used
        elif kind in (list, dict):
            if len(item) > _MAX_CONTAINER_ITEMS:
                return False, used
            if kind is dict:
                for key in item:
                    if type(key) is not str:
                        return False, used
                    used += len(key) + 1
                    if used > allowance:
                        return False, allowance
                entries = item.values()
            else:
                entries = item
            pending.extend((child, depth + 1) for child in entries)
        elif item is not None and kind is not bool:
            return False, used

        if used > allowance:
            return False, allowance
    return True, used


def _snapshot_outcome(findings) -> str:
    return "deny" if any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings) else "allow"


def _snapshot_with_gap(findings, gap):
    if any(item.rule == gap for item in findings):
        return "inconclusive"
    return _snapshot_outcome(findings)


def _policy_outcome(data: dict) -> str:
    if type(data) is not dict or set(data) != {"before", "after"}:
        raise ValueError("invalid policy comparison fixture")
    return "deny" if compare_policies(data["before"], data["after"])["broadened"] else "allow"


def _evaluate(name: object, data: object) -> str:
    try:
        if name == "http_snapshot":
            return _snapshot_outcome(check_http_snapshot(data))
        if name == "workload_snapshot":
            return _snapshot_outcome(check_workload_snapshot(data))
        if name == "policy_diff":
            return _policy_outcome(data)
        if name == "windows_snapshot":
            from .windows_snapshot import check_windows_snapshot
            return _snapshot_with_gap(check_windows_snapshot(data), "WINDOWS-SNAPSHOT-INCOMPLETE")
        if name == "php_snapshot":
            from .php_snapshot import check_php_snapshot
            return _snapshot_with_gap(check_php_snapshot(data), "PHP-SNAPSHOT-COVERAGE-GAP")
        if name == "ssh_snapshot":
            from .ssh_snapshot import check_ssh_snapshot
            return _snapshot_with_gap(check_ssh_snapshot(data), "SSH-SNAPSHOT-INCOMPLETE")
    except (TypeError, ValueError, RecursionError):
        # Diagnostics from parsers may contain fixture contents.
        return "inconclusive"
    return "inconclusive"


def run_cases(bundle: dict, requested_partition: str) -> dict:
    """Execute one partition and return an evidence campaign with computed outcomes."""
    if type(requested_partition) is not str or requested_partition not in _PARTITIONS:
        raise ValueError("invalid evaluation partition")
    if (type(bundle) is not dict or set(bundle) != {"version", "cases"}
            or not integer(bundle["version"], 1, 1)
            or type(bundle["cases"]) is not list or len(bundle["cases"]) > _MAX_CASES):
        raise ValueError("invalid evaluation bundle")

    seen = set()
    for case in bundle["cases"]:
        _validate_metadata(case)
        if case["id"] in seen:
            raise ValueError("duplicate evaluation scenario")
        seen.add(case["id"])

    campaign = {"version": 1, "cases": []}
    remaining = _MAX_RUN_UNITS
    for case in bundle["cases"]:
        if case["set"] != requested_partition:
            continue
        actual = "inconclusive"
        # Unknown envelope keys, including a submitted "actual", are not
        # accepted as input to any evaluator.
        if len(case) == len(_CASE_FIELDS) and set(case) == _CASE_FIELDS and type(case["evaluator"]) is str:
            supported, used = _json_fixture(case["input"], min(remaining, _MAX_FIXTURE_UNITS))
            remaining -= used
            if supported:
                actual = _evaluate(case["evaluator"], case["input"])
        campaign["cases"].append({
            "id": case["id"], "family": case["family"], "set": case["set"],
            "expected": case["expected"], "actual": actual,
        })
    return campaign
