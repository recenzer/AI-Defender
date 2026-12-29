"""Review selected OpenSSH settings in one already-resolved `sshd -T` snapshot.

No daemon, host, user account, authorized key, PAM stack, or network is consulted.
A snapshot captures one context only; Match settings can vary by connection.
"""

from __future__ import annotations

import re

from .model import Finding

_PATH = "ssh-snapshot"
_MAX_TEXT = 1024 * 1024
_MAX_LINES = 4096
_MAX_LINE = 8192
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_KEY = re.compile(r"[A-Za-z][A-Za-z0-9]{0,79}\Z")
_ALGO = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._+-]*\Z")
_ENV_PATTERN = re.compile(r"[!A-Za-z0-9_*?]+(?:,[!A-Za-z0-9_*?]+)*\Z")
_PORT_PATTERN = re.compile(r"(?:[^\s]+:)?(\*|[0-9]{1,5})\Z")
_BOOL = frozenset({"yes", "no"})
_AUTH_METHOD = frozenset({
    "gssapi-with-mic", "hostbased", "keyboard-interactive", "keyboard-interactive:pam",
    "keyboard-interactive:bsdauth", "none", "password", "publickey",
})
_FIELDS = frozenset({
    "permitrootlogin", "passwordauthentication", "permitemptypasswords", "authenticationmethods",
    "strictmodes", "permituserenvironment", "disableforwarding", "gatewayports", "allowtcpforwarding", "permitlisten",
    "kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
})
_LOG_LEVELS = frozenset({"quiet", "fatal", "error", "info", "verbose", "debug", "debug1", "debug2", "debug3"})
_REVIEW_OPTIONS = {
    "allowagentforwarding", "forcecommand", "hostbasedauthentication", "ignorerhosts", "permitopen", "permittunnel",
}
_WINDOWS_INAPPLICABLE = frozenset({"permitrootlogin", "strictmodes", "permituserenvironment"})
_KEY_ALIAS = {"pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
              "challengeresponseauthentication": "kbdinteractiveauthentication"}
_WEAK_SIGNATURES = frozenset({"ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss", "ssh-dss-cert-v01@openssh.com"})
_WEAK_ALGOS = {
    "kexalgorithms": ("SSH-SNAPSHOT-LEGACY-KEX", "key exchange", {
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
    }),
    "ciphers": ("SSH-SNAPSHOT-LEGACY-CIPHER", "cipher", {
        "3des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256",
    }),
    "macs": ("SSH-SNAPSHOT-LEGACY-MAC", "message authentication", {
        "hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
        "hmac-sha1-96", "hmac-sha1-96-etm@openssh.com",
    }),
    "hostkeyalgorithms": ("SSH-SNAPSHOT-LEGACY-HOST-SIGNATURE", "host signature", _WEAK_SIGNATURES),
    "pubkeyacceptedalgorithms": ("SSH-SNAPSHOT-LEGACY-USER-SIGNATURE", "user signature", _WEAK_SIGNATURES),
}


def _invalid() -> ValueError:
    return ValueError("Invalid OpenSSH effective configuration snapshot.")


def _finding(rule: str, severity: str, line: int, message: str, remediation: str) -> Finding:
    return Finding(rule, severity, _PATH, line, message, remediation)


def _read_fields(text: str, selected: frozenset[str]) -> dict[str, tuple[int, str]]:
    if not isinstance(text, str) or not text or len(text) > _MAX_TEXT:
        raise _invalid()
    lines = text.removeprefix("\ufeff").split("\n")
    if len(lines) > _MAX_LINES:
        raise _invalid()
    result = {}
    for ordinal, raw in enumerate(lines, start=1):
        raw = raw.removesuffix("\r")
        if len(raw) > _MAX_LINE or _CONTROL.search(raw):
            raise _invalid()
        element = raw.strip(" \t")
        if not element or element.startswith("#"):
            continue
        key, *rest = re.split(r"[ \t]+", element, maxsplit=1)
        if not _KEY.fullmatch(key):
            raise _invalid()
        key = key.lower()
        if key in {"match", "include"}:
            raise _invalid()
        key = _KEY_ALIAS.get(key, key)
        if key in selected:
            if key in result or not rest:
                raise _invalid()
            result[key] = (ordinal, rest[0])
    if not result:
        raise _invalid()
    return result


class _Review:
    def __init__(self, text: str, platform: str | None):
        self.platform = platform
        selected = _FIELDS
        if platform == "windows":
            selected = _FIELDS - _WINDOWS_INAPPLICABLE
        elif platform == "unix":
            selected = _FIELDS | {"kbdinteractiveauthentication"}
        # Older manual snapshots may omit LogLevel. Check X11 only where applicable.
        optional = {"loglevel", *_REVIEW_OPTIONS}
        if platform != "windows":
            optional.update({"x11forwarding", "x11uselocalhost"})
        self.fields = _read_fields(text, selected | optional)
        self.incomplete = set(selected).difference(self.fields)
        self.findings: list[Finding] = []

    def text(self, key: str) -> str:
        return self.fields.get(key, (1, ""))[1]

    def option(self, key: str, accepted: set[str] | frozenset[str]) -> str | None:
        value = self.text(key).lower()
        if value in accepted:
            return value
        self.incomplete.add(key)
        return None

    def add(self, key: str, rule: str, severity: str, message: str, remediation: str) -> None:
        self.findings.append(_finding(rule, severity, self.fields[key][0], message, remediation))


def _authentication_methods(review: _Review) -> tuple[tuple[str, ...], ...]:
    value = review.text("authenticationmethods").lower()
    if value == "any":
        return (("any",),)
    alternatives = tuple(tuple(option.split(",")) for option in value.split())
    if not alternatives or any(method not in _AUTH_METHOD for group in alternatives for method in group):
        review.incomplete.add("authenticationmethods")
        return ()
    return alternatives


def _authentication(review: _Review) -> None:
    root = None if review.platform == "windows" else review.option(
        "permitrootlogin", {"yes", "no", "without-password", "prohibit-password", "forced-commands-only"})
    if root == "yes":
        review.add("permitrootlogin", "SSH-SNAPSHOT-ROOT-LOGIN", "high",
                   "This connection context explicitly allows direct root login without a root-specific method restriction.",
                   "Disable direct root login and use named accounts with audited privilege elevation.")

    password = review.option("passwordauthentication", _BOOL)
    empty = review.option("permitemptypasswords", _BOOL)
    groups = _authentication_methods(review)
    if review.platform == "unix" and review.option("kbdinteractiveauthentication", _BOOL) == "yes" and any(
            len(group) == 1 and (group[0] == "any" or group[0].startswith("keyboard-interactive")) for group in groups):
        review.add("kbdinteractiveauthentication", "SSH-SNAPSHOT-KEYBOARD-INTERACTIVE-ONLY", "medium",
                   "This context allows keyboard-interactive as the sole SSH method.",
                   "Review the actual authentication backend or require another independent SSH method.")
    if password != "yes":
        return
    sole_password = ("any",) in groups or ("password",) in groups
    if sole_password:
        review.add("passwordauthentication", "SSH-SNAPSHOT-PASSWORD-ONLY", "medium",
                   "The configured SSH authentication paths permit password as the sole SSH method.",
                   "Disable standalone password authentication or require an additional factor; review external account and PAM controls separately.")

    if empty == "yes" and any(set(group).intersection({"any", "none", "password"}) for group in groups):
        sole_empty = sole_password or ("none",) in groups
        if sole_empty:
            review.add("permitemptypasswords", "SSH-SNAPSHOT-EMPTY-PASSWORD", "high",
                       "The configured SSH paths explicitly permit empty passwords without another SSH method.",
                       "Disable PermitEmptyPasswords and audit accounts for empty credentials.")
        else:
            review.add("permitemptypasswords", "SSH-SNAPSHOT-EMPTY-PASSWORD-FACTOR", "medium",
                       "The configured SSH paths permit an empty password as part of a multi-method authentication path.",
                       "Disable PermitEmptyPasswords and review that each required method adds independent protection.")


def _session_controls(review: _Review) -> None:
    if review.platform == "windows":
        return
    if review.option("strictmodes", _BOOL) == "no":
        review.add("strictmodes", "SSH-SNAPSHOT-STRICT-MODES-OFF", "medium",
                   "This SSH context disables ownership and permission checks on user files.",
                   "Enable StrictModes and correct any incompatible ownership or permissions before reloading SSH.")

    env = review.text("permituserenvironment")
    if not _ENV_PATTERN.fullmatch(env):
        review.incomplete.add("permituserenvironment")
    elif env.lower() == "yes" or "*" in env.split(",") and not any(part.startswith("!") for part in env.split(",")):
        review.add("permituserenvironment", "SSH-SNAPSHOT-USER-ENVIRONMENT", "medium",
                   "This SSH context broadly accepts user-controlled environment settings.",
                   "Disable PermitUserEnvironment or use a narrow reviewed allowlist.")


def _listen_rule(review: _Review) -> str | None:
    value = review.text("permitlisten").lower()
    if value in {"any", "*", "*:*"}:
        return "any"
    if value == "none":
        return "none"
    bounds = [_PORT_PATTERN.fullmatch(item) for item in value.split()]
    if not bounds or any(match is None or match[1] != "*" and int(match[1]) > 65535 for match in bounds):
        review.incomplete.add("permitlisten")
        return None
    return "restricted"


def _forwarding(review: _Review) -> None:
    disabled = review.option("disableforwarding", _BOOL)
    gateway = review.option("gatewayports", {"yes", "no", "clientspecified"})
    tcp = review.option("allowtcpforwarding", {"yes", "no", "all", "local", "remote"})
    listen = _listen_rule(review)
    if disabled == "no" and gateway in {"yes", "clientspecified"} and tcp in {"yes", "all", "remote"} and listen == "any":
        review.add("gatewayports", "SSH-SNAPSHOT-REMOTE-FORWARD", "medium",
                   "This SSH context permits remote TCP forwarding with non-loopback binds and no server listen allowlist.",
                   "Disable remote forwarding or restrict binding and listen requests; verify network controls separately.")
    if review.platform != "windows" and (
        disabled == "no" or "x11forwarding" in review.fields or "x11uselocalhost" in review.fields
    ):
        x11 = review.option("x11forwarding", _BOOL)
        local = review.option("x11uselocalhost", _BOOL)
        if disabled == "no" and x11 == "yes" and local == "no":
            review.add("x11uselocalhost", "SSH-SNAPSHOT-X11-WILDCARD", "medium",
                       "This SSH context permits X11 forwarding with the display proxy bound beyond loopback.",
                       "Set X11UseLocalhost yes or disable X11Forwarding if it is not needed.")


def _algorithms(review: _Review) -> None:
    for key, (rule, label, weak) in _WEAK_ALGOS.items():
        values = {part.strip() for part in review.text(key).split(",")}
        if any(not _ALGO.fullmatch(value) for value in values):
            review.incomplete.add(key)
            continue
        if values.intersection(weak):
            review.add(key, rule, "medium",
                       f"The effective SSH snapshot lists a known legacy {label} algorithm.",
                       "Prefer currently supported default algorithms and scope any necessary compatibility exception.")


def _optional_controls(review: _Review) -> None:
    if "hostbasedauthentication" in review.fields and review.option("hostbasedauthentication", _BOOL) == "yes":
        methods = _authentication_methods(review)
        if ("any",) in methods or ("hostbased",) in methods:
            review.add("hostbasedauthentication", "SSH-SNAPSHOT-HOSTBASED-ONLY", "medium",
                       "The server allows host-based authentication as the sole SSH method.",
                       "Disable host-based authentication unless trusted hosts and users are intentionally restricted and audited.")
        if review.platform != "windows" and any(set(group) & {"hostbased", "any"} for group in methods) and (
                "ignorerhosts" in review.fields and review.option("ignorerhosts", {"yes", "no", "shosts-only"}) == "no"):
            review.add("ignorerhosts", "SSH-SNAPSHOT-USER-RHOSTS-TRUST", "medium",
                       "This context consults user-managed .rhosts and .shosts files for host-based authentication.",
                       "Set IgnoreRhosts yes or disable host-based authentication unless per-user trust is required and reviewed.")
    if review.text("disableforwarding").lower() == "no":
        if "allowagentforwarding" in review.fields and review.option("allowagentforwarding", _BOOL) == "yes":
            review.add("allowagentforwarding", "SSH-SNAPSHOT-AGENT-FORWARDING", "low",
                       "This context allows clients to forward SSH agents to the server.",
                       "Disable agent forwarding where unnecessary; use a jump host without exposing the client agent where possible.")
        if "permittunnel" in review.fields and review.option(
                "permittunnel", {"yes", "no", "point-to-point", "ethernet"}) in {"yes", "point-to-point", "ethernet"}:
            review.add("permittunnel", "SSH-SNAPSHOT-TUNNEL-ALLOWED", "low",
                       "This context permits SSH tunnel interfaces if local permissions permit them.",
                       "Disable PermitTunnel unless approved tunnels are required and network routes are reviewed.")
        if (re.fullmatch(r"internal-sftp(?:[ \t]+.*)?", review.text("forcecommand"))
                and review.text("allowtcpforwarding").lower() in {"yes", "all", "local"}
                and review.text("permitopen").lower() in {"any", "*:*"}):
            review.add("permitopen", "SSH-SNAPSHOT-SFTP-TCP-FORWARDING", "medium",
                       "This SFTP-restricted context permits forwarding to unrestricted TCP destinations.",
                       "Disable forwarding for file-transfer-only accounts or explicitly restrict allowed destinations.")


def check_ssh_snapshot(text: str, *, platform: str | None = None) -> list[Finding]:
    """Report selected settings using fixed messages and snapshot line numbers."""
    review = _Review(text, platform)
    _authentication(review)
    _session_controls(review)
    _forwarding(review)
    _algorithms(review)
    _optional_controls(review)
    if "loglevel" in review.fields and review.option("loglevel", _LOG_LEVELS) == "quiet":
        review.add("loglevel", "SSH-SNAPSHOT-AUTH-LOGGING-OFF", "medium",
                   "This effective OpenSSH configuration sets LogLevel QUIET, suppressing routine authentication messages.",
                   "Use LogLevel INFO or VERBOSE and verify the host's authentication log collection.")
    if review.incomplete:
        review.findings.append(_finding("SSH-SNAPSHOT-INCOMPLETE", "medium", 1,
                                        "Some selected effective OpenSSH settings are missing or unsupported in this snapshot.",
                                        "Review a complete resolved snapshot for the intended connection context; do not treat omissions as safe defaults."))
    return review.findings
