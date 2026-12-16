"""Command-line interface. Project files and agent requests are data, never code."""

import argparse
from dataclasses import asdict, replace
import json
from pathlib import Path
import sys
from urllib.parse import quote

from . import __version__
from .model import Finding, SEVERITY
from .fileio import read_regular
from .scan import MAX_FINDINGS, scan_project, Scan, sort_findings
from .secrets import redact_credentials

MAX_JSON_BYTES = 2 * 1024 * 1024


def changed_paths(manifest: Path) -> set[str]:
    """Read an explicit UTF-8 NUL-delimited list of checkout-relative Git paths."""
    data = read_regular(manifest, MAX_JSON_BYTES)
    if not data:
        return set()
    if not data.endswith(b"\0"):
        raise ValueError("the changed-file manifest must end with NUL")
    paths = set(data[:-1].decode("utf-8").split("\0"))
    for path in paths:
        if not path or "\\" in path or any(part in {"", ".", ".."} for part in path.split("/")):
            raise ValueError("the changed-file manifest contains an invalid path")
    return paths


def changed_location(finding, paths):
    # The scanner reports archive members under the filename followed by "!/".
    # Dependency findings may include more than one artifact or lockfile.
    locations = (finding.path, *getattr(finding, "locations", ()))
    return next((location for location in locations
                 if location in paths or ("!/" in location and location.partition("!/")[0] in paths)), None)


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


def snapshot_report(findings, *gap_codes, threshold="high", tools=()):
    """Keep the original diagnostic stream and count only confirmed risk findings."""
    gaps = [item for item in findings if item.rule in gap_codes]
    incomplete = bool(gaps) or any(t.status == "incomplete" for t in tools)
    write_json({
        **({"tools": [asdict(t) for t in tools]} if tools else {}),
        "findings": [asdict(item) for item in findings],
        "incomplete": incomplete,
        "input_gaps": [asdict(item) for item in gaps],
        "finding_count": len(findings) - len(gaps),
    })
    if incomplete:
        return 2
    return int(any(SEVERITY[item.severity] >= SEVERITY[threshold] for item in findings))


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
                "artifactLocation": {"uri": quote(redact_credentials(finding.path), safe="/")},
                "region": {"startLine": finding.line},
            }}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI-Defender", "version": __version__,
                                "rules": [{"id": name} for name in rule_names]}},
            "invocations": [{
                "executionSuccessful": not scan.incomplete,
                "toolExecutionNotifications": [
                    {"level": "warning",
                     "message": {"text": f"{redact_credentials(item.path)}: {item.message} {item.remediation}"}}
                    for item in scan.input_gaps
                ] + [
                    {"level": "warning", "message": {"text": f"{tool.name} incomplete ({tool.reason})"}}
                    for tool in scan.tools if tool.status == "incomplete"
                ],
            }],
            "results": results,
        }],
    }


def text_report(scan: Scan):
    for item in scan.input_gaps:
        path = json.dumps(redact_credentials(item.path), ensure_ascii=True)
        print(f"INCOMPLETE {path}:{item.line} {item.rule}: {item.message} {item.remediation}")
    for item in scan.findings:
        # Escape control characters in names taken from an untrusted repository.
        path = json.dumps(redact_credentials(item.path), ensure_ascii=True)
        print(f"{item.severity.upper():8} {path}:{item.line} {item.rule}: {item.message}")
        print(f"    {item.remediation}")
    for tool in scan.tools:
        extra = f" ({tool.reason})" if tool.reason else ""
        print(f"{tool.name}: {tool.status}{extra}, inputs {tool.inputs}, findings {tool.findings}")
    print(f"Scanned {scan.scanned}; skipped {scan.skipped}; unsupported content {scan.unread_content}; "
          f"uninspected policies {scan.unsupported_policies}; "
          f"input gaps {len(scan.input_gaps)}; "
          f"incomplete reads {scan.errors}; "
          f"imported {scan.imported}; import omissions {scan.import_omitted}; "
          f"findings {len(scan.findings)}.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aidefender")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    rules = commands.add_parser("rules", help="list built-in security rules by category")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    tools = commands.add_parser("tools", help="verify the optional analyzers and list their selected rules")
    tools.add_argument("--format", choices=("text", "json"), default="text")
    imported = commands.add_parser("nuclei-report", help="summarize a saved Nuclei text or JSONL report offline")
    imported.add_argument("report", type=Path)
    scan = commands.add_parser("scan", help="scan local files without executing them")
    scan.add_argument("root", type=Path)
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--fail-on", choices=(*SEVERITY, "none"), default="high")
    scan.add_argument("--import-sarif", type=Path, action="append", default=[])
    scan.add_argument("--changed-files", type=Path, metavar="MANIFEST",
                      help="report findings only on paths in a UTF-8 NUL-delimited manifest")
    scan.add_argument("--osv", action="store_true", help="check resolved dependencies with the local OSV database")
    scan.add_argument("--local-analyzers", action="store_true", help="audit workflows and saved images with offline tools")
    scan.add_argument("--strict", action="store_true", help="fail on incomplete input or no readable text files")
    guard = commands.add_parser("guard", help="make a decision without executing the action")
    guard.add_argument("--workspace", type=Path, required=True)
    guard.add_argument("--policy", type=Path, required=True)
    guard.add_argument("--request", type=Path, required=True)
    guard_export = commands.add_parser("guard-export", help="prepare pinned text files for an isolated agent")
    guard_export.add_argument("--workspace", type=Path, required=True)
    guard_export.add_argument("--policy", type=Path, required=True)
    guard_export.add_argument("--requests", type=Path, required=True)
    inventory = commands.add_parser("inventory", help="list packages locked in local files")
    inventory.add_argument("root", type=Path)
    npm_installed = commands.add_parser("npm-installed", help="check installed npm packages against offline lock tarballs")
    npm_installed.add_argument("root", type=Path)
    npm_installed.add_argument("--cache", type=Path, required=True)
    npm_installed.add_argument("--lock-sha256")
    wheel = commands.add_parser("wheel-integrity", usage="%(prog)s PATH.whl --sha256 TRUSTED_SHA256",
                                help="check a local Python wheel against a trusted SHA-256 and its RECORD")
    wheel.add_argument("archive", type=Path, nargs="?", metavar="PATH.whl")
    wheel.add_argument("--sha256", metavar="TRUSTED_SHA256", help="required SHA-256 from an independent trusted source")
    advisories = commands.add_parser("advisories", help="compare inventory with local OSV data")
    advisories.add_argument("--inventory", type=Path, required=True)
    advisories.add_argument("--records", type=Path, required=True)
    osv_capture = commands.add_parser("osv-capture", help="send locked package names and versions to OSV")
    osv_capture.add_argument("root", type=Path)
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
    ufw = commands.add_parser("ufw-snapshot", help="review saved English UFW status and broad inbound rules")
    ufw.add_argument("snapshot", type=Path)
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
    for command in (scan, headers, container, ssh):
        command.add_argument("--extended", action="store_true", help="include optional local analysis and coverage")
    args = parser.parse_args(argv)

    try:
        if args.command == "tools":
            from .tool_files import tool_inventory
            from .tool_rules import rule_ids

            inventory = tool_inventory()
            for item in inventory:
                prefix = "CSP-EVALUATOR" if item["id"] == "csp" else item["id"].upper()
                item["rules"] = rule_ids(prefix + "-")
            if args.format == "json":
                write_json({"tools": inventory, "additional_snapshot_rules": rule_ids("EXT-")})
            else:
                for item in inventory:
                    print(f"{item['name']} {item['version']}: {item['status']} ({len(item['rules'])} rules)")
                print(f"Extra SSH and Docker rules: {len(rule_ids('EXT-'))}")
            return 2 if any(item["status"] != "verified" for item in inventory) else 0

        if args.command == "nuclei-report":
            from .nuclei_report import exit_code, read_report

            result = read_report(args.report)
            write_json(result)
            return exit_code(result)

        if args.command == "rules":
            from .rules import RULES, counts

            totals = counts()
            if args.format == "json":
                write_json({"counts": totals, "rules": RULES})
            else:
                print("Project / infrastructure / integrity: " + " / ".join(map(str, totals.values())))
                for category, groups in RULES.items():
                    print(f"{category}: " + ", ".join(f"{key} {len(items)}" for key, items in groups.items()))
                print("Use --format json for all rule IDs. Coverage gaps and external reports are excluded.")
            return 0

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
            snapshot = read_json(args.snapshot)
            findings = inspect(snapshot)
            if args.command == "container-snapshot" and args.extended:
                from .extended_snapshot import extra_docker

                additional, tools = extra_docker(snapshot)
                return snapshot_report([*findings, *additional], gap, tools=tools)
            return snapshot_report(findings, gap)

        if args.command in ("ssh-snapshot", "ufw-snapshot"):
            if args.command == "ssh-snapshot":
                from .ssh_snapshot import check_ssh_snapshot as inspect
                gap = "SSH-SNAPSHOT-INCOMPLETE"
            else:
                from .ufw_snapshot import check_ufw_snapshot as inspect
                gap = "UFW-SNAPSHOT-INCOMPLETE"
            snapshot = read_regular(args.snapshot, MAX_JSON_BYTES).decode("utf-8-sig")
            findings = inspect(snapshot)
            if args.command == "ssh-snapshot" and args.extended:
                from .extended_snapshot import extra_ssh

                additional, tools = extra_ssh(snapshot)
                return snapshot_report([*findings, *additional], gap, tools=tools)
            return snapshot_report(findings, gap)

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
            return snapshot_report(findings, "SSH-SNAPSHOT-INCOMPLETE", threshold=check["threshold"])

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
            return snapshot_report(findings, "TF-PLAN-UNRESOLVED", "TF-PLAN-INCOMPLETE")

        if args.command == "policy-diff":
            from .policy_diff import compare_policies

            result = compare_policies(read_json(args.before), read_json(args.after))
            write_json(result)
            return int(bool(result["broadened"]))

        if args.command == "workload":
            from .workload_snapshot import check_workload_snapshot

            findings = check_workload_snapshot(read_json(args.snapshot))
            return snapshot_report(findings)

        if args.command == "evidence":
            from .evidence import summarize_evidence

            if len(args.campaign) > 24:
                raise ValueError("too many evidence campaigns")
            result = summarize_evidence(read_json(args.policy), (read_json(p) for p in args.campaign))
            write_json(result)
            return {"passed": 0, "failed": 1, "insufficient": 2}[result["status"]]

        if args.command == "http-snapshot":
            from .http_checks import check_http_snapshot

            snapshot = read_json(args.snapshot)
            if args.extended:
                from .extended_snapshot import extended_http
                from .server_check import _tool

                findings, tools = extended_http(snapshot, _tool("node"))
                return snapshot_report(findings, tools=tools)
            findings = check_http_snapshot(snapshot)
            return snapshot_report(findings)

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

        if args.command == "wheel-integrity":
            from .wheel_integrity import audit_wheel

            result = audit_wheel(args.archive, args.sha256)
            write_json(result)
            return {"passed": 0, "blocked": 1, "incomplete": 2}[result["status"]]

        if args.command == "osv-capture":
            from time import time

            from .advisories import OSV_QUERY_SOURCE, query_packages, review_query_snapshot
            from .inventory import collect
            from .osv_capture import CaptureError, capture_queries, fetch_public_osv

            packages = query_packages(collect(args.root))
            started_at = int(time())
            try:
                queries = capture_queries(packages, fetch_public_osv)
            except CaptureError:
                print("AI-Defender: OSV package queries were incomplete.", file=sys.stderr)
                return 2
            snapshot = {"version": 1, "source": OSV_QUERY_SOURCE, "started_at": started_at, "queries": queries}
            review_query_snapshot(snapshot, packages, now=int(time()))
            encoded = json.dumps(snapshot, ensure_ascii=True, separators=(",", ":"))
            if len(encoded) + 1 > MAX_JSON_BYTES:
                raise ValueError("OSV query snapshot is too large for the release gate.")
            print(encoded)
            return 0

        if args.command == "advisories":
            from .advisories import match_advisories

            inventory_data = read_json(args.inventory)
            result = match_advisories(inventory_data, read_json(args.records))
            unsupported_files = inventory_data.get("unsupported_files", [])
            omitted_packages = inventory_data.get("omitted_packages", 0)
            lockfiles = inventory_data.get("lockfiles", [])
            if (not isinstance(unsupported_files, list) or not isinstance(lockfiles, list)
                    or type(omitted_packages) is not int or omitted_packages < 0):
                raise ValueError("Invalid inventory coverage metadata.")
            gaps = []
            if unsupported_files:
                gaps.append("unsupported_lockfiles")
            if omitted_packages:
                gaps.append("omitted_packages")
            if "lockfiles" in inventory_data and not lockfiles:
                gaps.append("no_supported_lockfiles")
            if not result["packages_checked"]:
                gaps.append("no_packages")
            if not result["advisories_checked"]:
                gaps.append("no_active_advisories")
            result["input_gaps"] = gaps
            write_json(result)
            if result["matches"]:
                return 1
            return 2 if gaps or result["coverage_gaps"] else 0

        if args.command == "guard":
            from .guard import evaluate

            decision = evaluate(read_json(args.policy), read_json(args.request), args.workspace)
            write_json(asdict(decision))
            return 0 if decision.allowed else 1

        if args.command == "guard-export":
            from .guard import prepare_read_snapshot

            snapshot = prepare_read_snapshot(read_json(args.policy), read_json(args.requests), args.workspace)
            print(json.dumps(snapshot, ensure_ascii=True, separators=(",", ":")))
            return 0

        from .osv_scanner import prepared as osv_prepared
        from .tool_files import local_analyzers_prepared

        changed = changed_paths(args.changed_files) if args.changed_files is not None else None
        frozen = getattr(sys, "frozen", False)
        options = {"local_analyzers": True} if args.local_analyzers or (frozen and local_analyzers_prepared()) else {}
        remaining_paths = changed.copy() if changed is not None else None
        if remaining_paths is not None:
            options["remaining_paths"] = remaining_paths
        result = scan_project(args.root, extended=args.extended, osv=args.osv or (frozen and osv_prepared()), **options)
        if args.import_sarif:
            from .imports import from_sarif

            if len(args.import_sarif) > 16:
                raise ValueError("too many input reports")
            for path in args.import_sarif:
                findings, omitted = from_sarif(read_json(path))
                remaining = MAX_FINDINGS - len(result.findings) - len(result.input_gaps)
                result.findings.extend(findings[:remaining])
                result.imported += min(remaining, len(findings))
                result.import_omitted += omitted + max(0, len(findings) - remaining)
            sort_findings(result)
        scope = None
        if changed is not None:
            result.findings = [replace(item, path=location) for item in result.findings
                               if (location := changed_location(item, changed)) is not None]
            scope = {"mode": "changed-files", "selected_paths": len(changed), "uninspected_paths": len(remaining_paths)}
            if remaining_paths:
                result.input_gaps.append(Finding(
                    "SCAN.INPUT.SCOPE", "medium", ".", 1,
                    f"{len(remaining_paths)} changed paths did not reach a supported scanner.",
                    "Review skipped, unrecognized or unreadable changed files separately.",
                ))
        if args.format == "json":
            report = asdict(result)
            if scope is not None:
                report["scope"] = scope
            if not result.tools and not args.extended:
                report.pop("tools")
            report["incomplete"] = result.incomplete
            for finding in report["findings"] + report["input_gaps"]:
                finding["path"] = redact_credentials(finding["path"])
            write_json(report)
        elif args.format == "sarif":
            report = sarif(result)
            if scope is not None:
                report["runs"][0]["properties"] = {"aidefenderScope": scope}
            write_json(report)
        else:
            if scope is not None:
                print(f"Finding scope: {len(changed)} changed paths, {len(remaining_paths)} uninspected.")
            text_report(result)
        if (result.errors or result.import_omitted or (args.strict and result.incomplete)
                or any(tool.status == "incomplete" for tool in result.tools)):
            return 2
        return int(args.fail_on != "none" and any(
            SEVERITY[item.severity] >= SEVERITY[args.fail_on] for item in result.findings
        ))
    except (OSError, ValueError, RecursionError):
        # Input paths and JSON diagnostics may contain sensitive values.
        print("AI-Defender: check incomplete, unable to read or validate the input.", file=sys.stderr)
        return 2
