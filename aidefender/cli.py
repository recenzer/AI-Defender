"""Command-line interface. Project files and agent requests are data, never code."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from urllib.parse import quote

from . import __version__
from .model import SEVERITY
from .fileio import read_regular
from .scan import MAX_FINDINGS, scan_project, Scan, sort_findings

MAX_JSON_BYTES = 2 * 1024 * 1024


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("a JSON object contains a duplicate key")
        result[key] = value
    return result


def read_json(path: Path):
    return json.loads(read_regular(path, MAX_JSON_BYTES), object_pairs_hook=unique_keys)


def write_json(obj):
    print(json.dumps(obj, ensure_ascii=True, indent=2))


def sarif(scan: Scan):
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rule_names = sorted({finding.rule for finding in scan.findings})
    results = []
    for finding in scan.findings:
        results.append({
            "ruleId": finding.rule,
            "level": levels[finding.severity],
            "message": {"text": f"{finding.message} {finding.remediation}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(finding.path, safe="/")},
                "region": {"startLine": finding.line},
            }}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI-Defender", "version": __version__,
                                "rules": [{"id": name} for name in rule_names]}},
            "invocations": [{"executionSuccessful": not scan.errors}],
            "results": results,
        }],
    }


def text_report(scan: Scan):
    for item in scan.findings:
        # Escape control characters in names taken from an untrusted repository.
        path = json.dumps(item.path, ensure_ascii=True)
        print(f"{item.severity.upper():8} {path}:{item.line} {item.rule}: {item.message}")
        print(f"    {item.remediation}")
    print(f"Scanned {scan.scanned}; skipped {scan.skipped}; unsupported content {scan.unread_content}; "
          f"uninspected policies {scan.unsupported_policies}; "
          f"incomplete reads {scan.errors}; "
          f"imported {scan.imported}; import omissions {scan.import_omitted}; "
          f"findings {len(scan.findings)}.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aidefender")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan local files without executing them")
    scan.add_argument("root", type=Path)
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--fail-on", choices=(*SEVERITY, "none"), default="high")
    scan.add_argument("--import-sarif", type=Path, action="append", default=[])
    scan.add_argument("--strict", action="store_true", help="fail if content could not be decoded or read")
    guard = commands.add_parser("guard", help="make a decision without executing the action")
    guard.add_argument("--workspace", type=Path, required=True)
    guard.add_argument("--policy", type=Path, required=True)
    guard.add_argument("--request", type=Path, required=True)
    inventory = commands.add_parser("inventory", help="list packages locked in local files")
    inventory.add_argument("root", type=Path)
    npm_installed = commands.add_parser("npm-installed", help="check installed npm packages against offline lock tarballs")
    npm_installed.add_argument("root", type=Path)
    npm_installed.add_argument("--cache", type=Path, required=True)
    npm_installed.add_argument("--lock-sha256")
    advisories = commands.add_parser("advisories", help="compare inventory with local OSV data")
    advisories.add_argument("--inventory", type=Path, required=True)
    advisories.add_argument("--records", type=Path, required=True)
    evidence = commands.add_parser("evidence", help="grade evaluated scenarios by threat family")
    evidence.add_argument("--policy", type=Path, required=True)
    evidence.add_argument("--campaign", type=Path, action="append", required=True)
    measure = commands.add_parser("measure", help="run selected offline defensive scenarios")
    measure.add_argument("bundle", type=Path)
    measure.add_argument("--partition", choices=("regression", "held_out"), required=True)
    headers = commands.add_parser("http-snapshot", help="check previously captured response headers")
    headers.add_argument("snapshot", type=Path)
    history = commands.add_parser("git-secrets", help="check reachable local Git objects for recognizable secrets")
    history.add_argument("repository", type=Path)
    history.add_argument("--git", type=Path, required=True, help="absolute path to a trusted Git executable")
    workload = commands.add_parser("workload", help="review a Kubernetes workload JSON snapshot")
    workload.add_argument("snapshot", type=Path)
    windows = commands.add_parser("windows-snapshot", help="review a captured Windows protection snapshot")
    windows.add_argument("snapshot", type=Path)
    php = commands.add_parser("php-snapshot", help="review captured PHP web-runtime settings")
    php.add_argument("snapshot", type=Path)
    container = commands.add_parser("container-snapshot", help="review a captured Docker inspect response")
    container.add_argument("snapshot", type=Path)
    terraform = commands.add_parser("terraform-plan", help="review captured Terraform JSON changes")
    terraform.add_argument("snapshot", type=Path)
    ssh = commands.add_parser("ssh-snapshot", help="review previously captured effective OpenSSH settings")
    ssh.add_argument("snapshot", type=Path)
    ssh_contexts = commands.add_parser("ssh-contexts", help="review effective OpenSSH settings for the planned contexts")
    ssh_contexts.add_argument("snapshot", type=Path)
    ssh_contexts.add_argument("--plan", type=Path, required=True)
    ssh_contexts.add_argument("--check", required=True)
    policies = commands.add_parser("policy-diff", help="reject a broadening of agent file permissions")
    policies.add_argument("--before", type=Path, required=True)
    policies.add_argument("--after", type=Path, required=True)
    promotion = commands.add_parser("promotion", help="run a trusted offline release assessment plan")
    promotion.add_argument("--artifact", type=Path, required=True)
    promotion.add_argument("--evidence", type=Path, required=True)
    promotion.add_argument("--plan", type=Path, required=True)
    promotion.add_argument("--scope", required=True)
    promotion.add_argument("--revision", type=int, required=True)
    promotion.add_argument("--npm-cache", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "git-secrets":
            from .git_history import scan_git_history

            result = scan_git_history(args.repository, args.git)
            write_json(result)
            return {"passed": 0, "blocked": 1, "incomplete": 2}[result["status"]]

        if args.command == "promotion":
            from .promotion import evaluate_promotion

            if not args.plan.resolve(strict=True).is_relative_to(args.evidence.resolve(strict=True)):
                raise ValueError("promotion plan must be in the trusted evidence tree")
            result = evaluate_promotion(read_json(args.plan), args.artifact, args.evidence, args.scope, args.revision,
                                        npm_cache=args.npm_cache)
            write_json(result)
            return {"passed": 0, "blocked": 1, "incomplete": 2}[result["status"]]

        if args.command in ("windows-snapshot", "php-snapshot", "container-snapshot"):
            if args.command == "windows-snapshot":
                from .windows_snapshot import check_windows_snapshot as inspect
                gap = "WINDOWS-SNAPSHOT-INCOMPLETE"
            elif args.command == "php-snapshot":
                from .php_snapshot import check_php_snapshot as inspect
                gap = "PHP-SNAPSHOT-COVERAGE-GAP"
            else:
                from .container_snapshot import check_container_snapshot as inspect
                gap = "CONTAINER-SNAPSHOT-INCOMPLETE"
            findings = inspect(read_json(args.snapshot))
            write_json({"findings": [asdict(item) for item in findings]})
            if any(item.rule == gap for item in findings):
                return 2
            return int(any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings))

        if args.command == "ssh-snapshot":
            from .ssh_snapshot import check_ssh_snapshot

            findings = check_ssh_snapshot(read_regular(args.snapshot, MAX_JSON_BYTES).decode("utf-8-sig"))
            write_json({"findings": [asdict(item) for item in findings]})
            if any(item.rule == "SSH-SNAPSHOT-INCOMPLETE" for item in findings):
                return 2
            return int(any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings))

        if args.command == "ssh-contexts":
            from .ssh_contexts import check_ssh_contexts

            plan = read_json(args.plan)
            checks = plan.get("checks") if isinstance(plan, dict) else None
            if not isinstance(checks, list) or not 1 <= len(checks) <= 12:
                raise ValueError("Invalid OpenSSH collector plan.")
            selected = [check for check in checks if isinstance(check, dict) and check.get("id") == args.check]
            if len(selected) != 1 or selected[0].get("kind") != "ssh-contexts" or selected[0].get("threshold") not in (
                    "low", "medium", "high"):
                raise ValueError("Invalid OpenSSH context check.")
            check, = selected
            findings = check_ssh_contexts(read_json(args.snapshot), check.get("contexts"), check.get("platform"))
            write_json({"findings": [asdict(item) for item in findings]})
            if any(item.rule == "SSH-SNAPSHOT-INCOMPLETE" for item in findings):
                return 2
            return int(any(SEVERITY[item.severity] >= SEVERITY[check["threshold"]] for item in findings))

        if args.command == "measure":
            from .measure import run_cases

            campaign = run_cases(read_json(args.bundle), args.partition)
            write_json(campaign)
            if not campaign["cases"] or any(row["actual"] == "inconclusive" for row in campaign["cases"]):
                return 2
            return int(any(row["actual"] != row["expected"] for row in campaign["cases"]))

        if args.command == "terraform-plan":
            from .terraform_plan import check_terraform_plan

            findings = check_terraform_plan(read_json(args.snapshot))
            write_json({"findings": [asdict(item) for item in findings]})
            if any(item.rule in ("TF-PLAN-UNRESOLVED", "TF-PLAN-INCOMPLETE") for item in findings):
                return 2
            return int(any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings))

        if args.command == "policy-diff":
            from .policy_diff import compare_policies

            result = compare_policies(read_json(args.before), read_json(args.after))
            write_json(result)
            return int(bool(result["broadened"]))

        if args.command == "workload":
            from .workload_snapshot import check_workload_snapshot

            findings = check_workload_snapshot(read_json(args.snapshot))
            write_json({"findings": [asdict(item) for item in findings]})
            return int(any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings))

        if args.command == "evidence":
            from .evidence import summarize_evidence

            if len(args.campaign) > 24:
                raise ValueError("too many evidence campaigns")
            result = summarize_evidence(read_json(args.policy), (read_json(p) for p in args.campaign))
            write_json(result)
            return {"passed": 0, "failed": 1, "insufficient": 2}[result["status"]]

        if args.command == "http-snapshot":
            from .http_checks import check_http_snapshot

            findings = check_http_snapshot(read_json(args.snapshot))
            write_json({"findings": [asdict(item) for item in findings]})
            return int(any(SEVERITY[item.severity] >= SEVERITY["high"] for item in findings))

        if args.command == "inventory":
            from .inventory import collect

            result = collect(args.root)
            write_json(result)
            return 2 if not result["lockfiles"] or result["unsupported_files"] or result["omitted_packages"] else 0

        if args.command == "npm-installed":
            from .npm_installed import audit_npm_installed

            result = audit_npm_installed(args.root, args.cache, lock_digest=args.lock_sha256)
            write_json(result)
            return {"passed": 0, "blocked": 1, "incomplete": 2}[result["status"]]

        if args.command == "advisories":
            from .advisories import match_advisories

            result = match_advisories(read_json(args.inventory), read_json(args.records))
            write_json(result)
            return 1 if result["matches"] else 2 if result["coverage_gaps"] else 0

        if args.command == "guard":
            from .guard import evaluate

            decision = evaluate(read_json(args.policy), read_json(args.request), args.workspace)
            write_json(asdict(decision))
            return 0 if decision.allowed else 1

        result = scan_project(args.root)
        if args.import_sarif:
            from .imports import from_sarif

            if len(args.import_sarif) > 16:
                raise ValueError("too many input reports")
            for path in args.import_sarif:
                findings, omitted = from_sarif(read_json(path))
                remaining = MAX_FINDINGS - len(result.findings)
                result.findings.extend(findings[:remaining])
                result.imported += min(remaining, len(findings))
                result.import_omitted += omitted + max(0, len(findings) - remaining)
            sort_findings(result)
        if args.format == "json":
            write_json(asdict(result))
        elif args.format == "sarif":
            write_json(sarif(result))
        else:
            text_report(result)
        if (result.errors or result.import_omitted or
                (args.strict and (result.unread_content or result.unsupported_policies))):
            return 2
        return int(args.fail_on != "none" and any(
            SEVERITY[item.severity] >= SEVERITY[args.fail_on] for item in result.findings
        ))
    except (OSError, ValueError, RecursionError):
        # Input paths and JSON diagnostics may contain sensitive values.
        print("AI-Defender: unable to read or validate the input.", file=sys.stderr)
        return 2
