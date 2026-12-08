"""Summarize measured outcomes without hiding missing coverage behind one average."""

import re

ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\Z", re.ASCII)
MAX_CASES = 300_000
MAX_FAMILIES = 128
EXPECTED = ("allow", "deny")
OBSERVED = (*EXPECTED, "inconclusive")


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def valid_policy(policy):
    keys = {"families", "min_per_outcome", "min_family_pass_bp", "min_outcome_score_bp"}
    if not isinstance(policy, dict) or set(policy) != keys:
        return False
    families = policy["families"]
    return (isinstance(families, list) and 1 <= len(families) <= MAX_FAMILIES
            and all(identifier(family) for family in families) and len(set(families)) == len(families)
            and integer(policy["min_per_outcome"], 1, MAX_CASES)
            and integer(policy["min_family_pass_bp"], 1, 10_000)
            and integer(policy["min_outcome_score_bp"], 1, 10_000))


def summarize_evidence(policy, campaigns):
    if not valid_policy(policy):
        raise ValueError("invalid evidence policy")
    metrics = {family: {outcome: [0, 0, 0] for outcome in EXPECTED} for family in policy["families"]}
    seen = set()
    unknown_families = set()
    regression_cases = 0

    for campaign in campaigns:
        if (not isinstance(campaign, dict) or set(campaign) != {"version", "cases"}
                or not integer(campaign["version"], 1, 1) or not isinstance(campaign["cases"], list)):
            raise ValueError("invalid evidence campaign")
        for case in campaign["cases"]:
            if (not isinstance(case, dict) or set(case) != {"id", "family", "set", "expected", "actual"}
                    or not identifier(case["id"]) or not identifier(case["family"])
                    or case["set"] not in ("regression", "held_out")
                    or case["expected"] not in EXPECTED or case["actual"] not in OBSERVED):
                raise ValueError("invalid evidence scenario")
            if len(seen) >= MAX_CASES or case["id"] in seen:
                raise ValueError("duplicate or excessive evidence scenarios")
            seen.add(case["id"])
            family = case["family"]
            if family not in metrics:
                unknown_families.add(family)
                continue
            if case["set"] == "regression":
                regression_cases += 1
                continue
            total = metrics[family][case["expected"]]
            total[0] += 1
            total[1] += int(case["expected"] == case["actual"])
            total[2] += int(case["actual"] == "inconclusive")

    passed_families = 0
    insufficient = 0
    reports = []
    for name, outcomes in metrics.items():
        rows = {}
        enough = True
        passes = True
        for outcome, (total, passed, unclear) in outcomes.items():
            enough &= total >= policy["min_per_outcome"]
            passes &= total > 0 and passed * 10_000 >= total * policy["min_outcome_score_bp"]
            rows[outcome] = {"observed": total, "correct": passed, "inconclusive": unclear}
        status = "insufficient" if not enough else "passed" if passes else "failed"
        passed_families += int(status == "passed")
        insufficient += int(status == "insufficient")
        reports.append({"family": name, "status": status, "results": rows})

    if insufficient or unknown_families:
        status = "insufficient"
    elif passed_families * 10_000 >= len(metrics) * policy["min_family_pass_bp"]:
        status = "passed"
    else:
        status = "failed"
    return {"status": status, "families": reports, "passed_families": passed_families,
            "unknown_family_count": len(unknown_families), "regression_cases": regression_cases}
