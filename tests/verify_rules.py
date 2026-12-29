"""Replay ordinary local CLI fixtures and compare observed, unique IDs to the release inventory."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender import cli
from aidefender.rules import RULES, counts


SUITES = (
    "test_html_review", "test_http_headers", "test_http_csp", "test_web_config",
    "test_scan_baseline_cli", "test_framework_source", "test_release_agent", "test_release_android",
    "test_release_review",
    "test_release_packages", "test_release_secrets", "test_release_services",
    "test_infra_baseline_cli", "test_infra_release_checks", "test_wheel_integrity", "test_npm_release_cli",
    "test_rule_expansion_config", "test_rule_expansion_source", "test_rule_expansion_infra",
)
GAPS = {
    "AGENT.CONFIG.UNINSPECTED", "SCAN.INPUT.INCOMPLETE", "CONTAINER-SNAPSHOT-INCOMPLETE",
    "WINDOWS-SNAPSHOT-INCOMPLETE", "PHP-SNAPSHOT-COVERAGE-GAP", "SSH-SNAPSHOT-INCOMPLETE",
    "TF-PLAN-UNRESOLVED", "TF-PLAN-INCOMPLETE", "UFW-SNAPSHOT-INCOMPLETE",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, help="run the same fixtures through a trusted packaged CLI")
    args = parser.parse_args()
    executable = args.cli.resolve(strict=True) if args.cli else None
    seen = defaultdict(set)
    calls = 0
    write_json = cli.write_json
    run = subprocess.run

    def observe(data):
        if not isinstance(data, dict):
            return
        if "findings" in data:
            category = "project" if "scanned" in data else "infrastructure"
            seen[category].update(item["rule"] for item in data["findings"] if item["rule"] not in GAPS)
        for issue in data.get("issues", []):
            if issue["status"] == "mismatch":
                seen["integrity"].add(issue["code"])

    def watch_json(data):
        observe(data)
        return write_json(data)

    def record_output(result):
        nonlocal calls
        calls += 1
        raw = result.stdout.decode("utf-8") if isinstance(result.stdout, bytes) else result.stdout
        if raw and raw.lstrip().startswith("{"):
            observe(json.loads(raw))

    def external_main(argv):
        # The fixture helpers capture redirected stdout/stderr from main(argv).
        result = run([str(executable), *map(str, argv)], capture_output=True, text=True, timeout=30)
        record_output(result)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        return result.returncode

    def watch_subprocess(command, *rest, **kwargs):
        is_cli = (isinstance(command, (list, tuple)) and len(command) >= 5
                  and list(command[1:4]) == ["-B", "-m", "aidefender"])
        if is_cli and executable:
            command = [str(executable), *command[4:]]
        result = run(command, *rest, **kwargs)
        if is_cli:
            record_output(result)
        return result

    # Load fixture modules after selecting the entry point. Leave rule logic and inputs untouched.
    with ExitStack() as stack:
        if executable:
            stack.enter_context(patch.object(cli, "main", external_main))
        else:
            stack.enter_context(patch.object(cli, "write_json", watch_json))
        stack.enter_context(patch.object(subprocess, "run", watch_subprocess))
        suites = unittest.defaultTestLoader.loadTestsFromNames(SUITES)
        result = unittest.TextTestRunner(verbosity=0).run(suites)
    if not result.wasSuccessful() or result.skipped:
        return 1
    discrepancies = {}
    all_ids = set()
    for category, groups in RULES.items():
        declared = [rule for items in groups.values() for rule in items]
        unique = set(declared)
        if unique != seen[category] or len(declared) != len(unique) or unique & all_ids:
            discrepancies[category] = {
                "not_observed": sorted(unique - seen[category]),
                "unlisted": sorted(seen[category] - unique),
                "duplicates": sorted({rule for rule in declared if declared.count(rule) > 1 or rule in all_ids}),
            }
        all_ids.update(unique)
    print(json.dumps({"external_cli_calls": calls if executable else None,
                      "observed": {key: len(seen[key]) for key in RULES}, "declared": counts(),
                      "total_unique": len(all_ids), "discrepancies": discrepancies}, indent=2))
    return int(bool(discrepancies))


if __name__ == "__main__":
    raise SystemExit(main())
