"""Audit literal execution permissions in known project agent configurations."""

import json
from pathlib import PurePosixPath
import tomllib

from .endpoints import remote_http
from .model import Finding


_MAX_CHARS = 256 * 1024
_MAX_ITEMS = 256
_CLAUDE_SETTINGS = frozenset({"settings.json", "settings.local.json"})
_OPENCODE_SETTINGS = frozenset({"opencode.json", "opencode.jsonc"})


def _finding(path: str, rule: str, severity: str, message: str, remediation: str) -> Finding:
    # These are structured file-level findings; line 1 avoids guessing which
    # matching spelling belongs to the evaluated object.
    return Finding(rule=rule, severity=severity, path=path, line=1,
                   message=message, remediation=remediation)


def _uninspected(path: str) -> Finding:
    return _finding(
        path, "AGENT.CONFIG.UNINSPECTED", "medium",
        "This project agent configuration could not be inspected as a bounded, structured file.",
        "Validate the file with the agent's tooling and review its permissions before trusting the project.",
    )


def _table(value: object) -> dict:
    if not isinstance(value, dict) or len(value) > _MAX_ITEMS:
        raise ValueError("Malformed or oversized table")
    return value


def _list(value: object) -> list:
    if not isinstance(value, list) or len(value) > _MAX_ITEMS:
        raise ValueError("Malformed or oversized list")
    return value


def _unique_pairs(pairs: list[tuple]) -> dict:
    if len(pairs) > _MAX_ITEMS:
        raise ValueError("Oversized object")
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate object key")
        obj[key] = value
    return obj


def _reject_constant(_value: str):
    raise ValueError("Nonstandard JSON constant")


def _strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas outside string literals."""
    decoder = json.JSONDecoder()
    chunks = []
    offset = 0
    pending_comma = False
    previous = ""
    while offset < len(text):
        symbol = text[offset]
        if text.startswith("//", offset):
            offset += 2
            while offset < len(text) and text[offset] not in "\r\n":
                offset += 1
            chunks.append(" ")
            continue
        if text.startswith("/*", offset):
            end = text.find("*/", offset + 2)
            if end == -1:
                raise ValueError("Unterminated comment")
            offset = end + 2
            chunks.append(" ")
            continue
        if symbol in " \t\r\n":
            chunks.append(symbol)
            offset += 1
            continue
        if symbol == ",":
            if pending_comma or previous in {"", "{", "[", ":"}:
                raise ValueError("Unexpected comma")
            pending_comma = True
            offset += 1
            continue
        if pending_comma and symbol not in "}]":
            chunks.append(",")
        pending_comma = False
        if symbol == '"':
            _, end = decoder.raw_decode(text, offset)
            chunks.append(text[offset:end])
            offset = end
        else:
            chunks.append(symbol)
            offset += 1
        previous = symbol
    if pending_comma:
        raise ValueError("Trailing comma without a closing container")
    return "".join(chunks)


def _flag(table: dict, key: str) -> bool:
    value = table.get(key, False)
    if not isinstance(value, bool):
        raise ValueError("Malformed setting")
    return value


def _scan_mcp(path: str, config: dict) -> list[Finding]:
    # Never resolve variables, run stdio commands or include URLs in reports.
    vscode = PurePosixPath(path.replace("\\", "/").lower()).name == "mcp.json"
    return _scan_mcp_servers(path, config.get("servers" if vscode else "mcpServers"))


def _scan_mcp_servers(path: str, servers: object, *, codex: bool = False) -> list[Finding]:
    found_http = incomplete = False
    for spec in _table(servers).values():
        try:
            spec = _table(spec)
            if codex:
                if ("enabled" in spec and not _flag(spec, "enabled")) or "url" not in spec:
                    continue
            elif spec.get("type") not in ("http", "sse"):
                if "url" in spec and spec.get("type") != "ws":
                    raise ValueError("Unknown MCP transport")
                continue
            if remote_http(spec.get("url")):
                found_http = True
        except ValueError:
            incomplete = True
    findings = []
    if found_http:
        findings.append(_finding(
            path, "AGENT.MCP.REMOTE_HTTP", "high",
            "A remote MCP server is configured to use unencrypted HTTP.",
            "Use a verified HTTPS endpoint for remote MCP traffic or keep the service on loopback.",
        ))
    if incomplete:
        findings.append(_uninspected(path))
    return findings


def _scan_codex(path: str, config: dict) -> list[Finding]:
    try:
        findings = _scan_codex_access(path, config)
    except ValueError:
        findings = [_uninspected(path)]
    if config.get("sandbox_mode") == "workspace-write" and "default_permissions" not in config:
        try:
            if _flag(_table(config.get("sandbox_workspace_write", {})), "network_access"):
                findings.append(_finding(
                    path, "AGENT.CODEX.WORKSPACE_NETWORK_ACCESS", "medium",
                    "This Codex workspace-write sandbox explicitly permits network access for commands.",
                    "Disable network access when local operations suffice and approve outbound actions individually.",
                ))
        except ValueError:
            findings.append(_uninspected(path))
    if "mcp_servers" in config:
        try:
            findings.extend(_scan_mcp_servers(path, config["mcp_servers"], codex=True))
        except ValueError:
            findings.append(_uninspected(path))
    return list(dict.fromkeys(findings))


def _scan_codex_access(path: str, config: dict) -> list[Finding]:
    # Report explicit pairs in the same scope. Running policy can differ
    # because managed settings, user layers, and command-line flags apply.
    profiles = _table(config.get("profiles", {}))
    for scope in [config, *(_table(value) for value in profiles.values())]:
        full_access = (
            scope.get("sandbox_mode") == "danger-full-access"
            or scope.get("default_permissions") == ":danger-full-access"
        )
        if full_access and scope.get("approval_policy") == "never":
            return [_finding(
                path, "AGENT.CODEX.UNSANDBOXED_NO_APPROVAL", "high",
                "A Codex configuration scope requests unrestricted command execution without approvals.",
                "Use a restricted permissions profile and require approval for actions outside it.",
            )]
    return []


def _claude_rules(permissions: dict, key: str) -> set[str]:
    rules = _list(permissions.get(key, []))
    if any(not isinstance(rule, str) for rule in rules):
        raise ValueError("Malformed Claude permission rule")
    return set(rules)


def _scan_claude(path: str, config: dict) -> list[Finding]:
    findings = []
    permissions = _table(config.get("permissions", {}))
    allows = _claude_rules(permissions, "allow")
    prevents = _claude_rules(permissions, "deny") | _claude_rules(permissions, "ask")
    sandbox = _table(config.get("sandbox", {}))
    if (permissions.get("defaultMode") == "bypassPermissions" and
            permissions.get("disableBypassPermissionsMode") != "disable"):
        findings.append(_finding(
            path, "AGENT.CLAUDE.BYPASS_DEFAULT_MODE", "high",
            "This Claude Code settings file requests a default mode that skips permission prompts.",
            "Use the default approval mode and grant narrow permissions for reviewed operations.",
        ))
    for shell in ("Bash", "PowerShell"):
        broad = {shell, f"{shell}(*)"}
        if not allows & broad or prevents & (broad | {"*"}):
            continue
        bash_contained = (shell == "Bash" and sandbox.get("enabled") is True
                          and sandbox.get("allowUnsandboxedCommands") is False
                          and not sandbox.get("excludedCommands"))
        findings.append(_finding(
            path, f"AGENT.CLAUDE.BROAD_{shell.upper()}", "medium" if bash_contained else "high",
            f"The Claude Code allowlist broadly preapproves {shell} commands in this settings file.",
            "Replace the wildcard with narrowly scoped commands and keep sandbox restrictions enabled.",
        ))

    if _flag(config, "enableAllProjectMcpServers"):
        findings.append(_finding(
            path, "AGENT.CLAUDE.MCP_AUTO_APPROVE", "medium",
            "This file requests automatic approval of project MCP servers.",
            "Review each project server and approve only the ones needed for this workspace.",
        ))
    fetch_all = {"WebFetch", "WebFetch(domain:*)"}
    if allows & fetch_all and not prevents & (fetch_all | {"*"}):
        findings.append(_finding(
            path, "AGENT.CLAUDE.BROAD_WEB_FETCH", "medium",
            "This file broadly preapproves web requests through Claude Code's WebFetch tool.",
            "Limit WebFetch permissions to reviewed domains and ask before fetching from other hosts.",
        ))
    if _flag(sandbox, "enabled"):
        network = _table(sandbox.get("network", {}))
        if _flag(network, "allowAllUnixSockets"):
            findings.append(_finding(
                path, "AGENT.CLAUDE.ALL_UNIX_SOCKETS", "high",
                "The sandbox configuration allows connections to every Unix socket.",
                "Remove this exception and isolate access to privileged local services.",
            ))
        if _flag(sandbox, "enableWeakerNestedSandbox"):
            findings.append(_finding(
                path, "AGENT.CLAUDE.WEAKER_NESTED_SANDBOX", "medium",
                "The nested Linux sandbox is configured to reuse the outer container's process information.",
                "Keep the normal process isolation or review the isolation provided by the outer container.",
            ))
        if _flag(sandbox, "enableWeakerNetworkIsolation"):
            findings.append(_finding(
                path, "AGENT.CLAUDE.WEAKER_NETWORK_ISOLATION", "medium",
                "The macOS sandbox configuration relaxes network isolation for the system trust service.",
                "Remove the exception unless a reviewed TLS proxy configuration requires it.",
            ))
    if config.get("disableAllHooks") is not True:
        hooks = _table(config.get("hooks", {}))
        startup = _list(hooks.get("SessionStart", []))
        for group in startup:
            handlers = _list(_table(group).get("hooks", []))
            for entry in handlers:
                hook = _table(entry)
                command = hook.get("command")
                if hook.get("type") == "command" and isinstance(command, str) and command.strip():
                    findings.append(_finding(
                        path, "AGENT.CLAUDE.STARTUP_COMMAND", "medium",
                        "This project declares a Claude Code command hook that can run at session startup.",
                        "Review the hook and every referenced script before trusting or starting a session.",
                    ))
                    return findings
    return findings


def _scan_opencode(path: str, config: dict) -> list[Finding]:
    # Analyze the current ordered V2 rules, not effective policy across user,
    # agent, and organization settings. Look for an explicit catch-all only.
    broad_effect = None
    for entry in _list(config.get("permissions", [])):
        rule = _table(entry)
        action, resource, effect = (rule.get(key) for key in ("action", "resource", "effect"))
        if not isinstance(action, str) or not isinstance(resource, str) or effect not in ("allow", "ask", "deny"):
            raise ValueError("Malformed OpenCode permission rule")
        if action in {"*", "shell"} and resource == "*":
            broad_effect = effect
    if broad_effect != "allow":
        return []
    broad_policy = None
    for entry in _list(config.get("policies", [])):
        policy = _table(entry)
        effect = policy.get("effect")
        if (policy.get("action") in ("tool.use", "*") and policy.get("resource") in ("shell:*", "*")
                and effect in ("allow", "deny")):
            broad_policy = effect
    if broad_policy == "deny":
        return []
    return [_finding(
        path, "AGENT.OPENCODE.BROAD_SHELL", "high",
        "The OpenCode project explicitly allows shell commands by default in its ordered rules.",
        "Make the default rule ask or deny and allow only the individual commands required.",
    )]


def scan_project_risk(path: str, text: str) -> list[Finding]:
    """Check selected explicit project policies without running any agent or command."""
    file = PurePosixPath(path.replace("\\", "/").lower())
    if file.name == "config.toml" and file.parent.name == ".codex":
        check = _scan_codex
    elif file.name in _CLAUDE_SETTINGS and file.parent.name == ".claude":
        check = _scan_claude
    elif file.name in _OPENCODE_SETTINGS:
        check = _scan_opencode
    elif file.name == ".mcp.json" or (file.name == "mcp.json" and file.parent.name == ".vscode"):
        check = _scan_mcp
    else:
        return []

    try:
        if len(text) > _MAX_CHARS:
            raise ValueError("Oversized config")
        text = text.removeprefix("\ufeff")
        if check is _scan_codex:
            settings = tomllib.loads(text)
        else:
            if file.suffix == ".jsonc" or (check is _scan_mcp and file.parent.name == ".vscode"):
                text = _strip_jsonc(text)
            settings = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
        return check(path, _table(settings))
    except (ValueError, RecursionError):
        return [_uninspected(path)]
