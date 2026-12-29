"""Review selected Windows protection settings from trusted, offline exports.

Expected provenance: Windows Firewall profile settings from ``ActiveStore``
and Microsoft Defender Antivirus status fields from one captured host. This
review does not verify active network categories, service health, individual
firewall rules, tamper or EDR policy, endpoint ownership, or other AV products.
Some checks need additional optional fields from the same providers.
"""

from __future__ import annotations

from .model import Finding

_PATH = "windows-snapshot"
_PROFILES = {"domain": "Domain", "private": "Private", "public": "Public"}
_MAX_PROFILES = 16
_MAX_ENUM = 128
_SECONDARY = {"passive", "passive mode", "sxs passive mode", "edr block mode"}
_DEFENDER_FLAGS = (
    ("AMServiceEnabled", "WINDOWS-DEFENDER-SERVICE-OFF", "The active-mode snapshot reports the Defender antimalware service disabled."),
    ("AntivirusEnabled", "WINDOWS-DEFENDER-AV-OFF", "The active-mode snapshot reports Defender Antivirus disabled."),
    ("RealTimeProtectionEnabled", "WINDOWS-DEFENDER-REALTIME-OFF", "The active-mode snapshot reports Defender real-time protection disabled."),
)
_OPTIONAL_DEFENDER_FLAGS = (
    ("BehaviorMonitorEnabled", "WINDOWS-DEFENDER-BEHAVIOR-OFF",
     "The active-mode snapshot reports Defender behavior monitoring disabled."),
    ("IoavProtectionEnabled", "WINDOWS-DEFENDER-DOWNLOAD-SCAN-OFF",
     "The active-mode snapshot reports Defender scanning of downloads and attachments disabled."),
)


def _invalid() -> ValueError:
    return ValueError("Invalid Windows protection snapshot.")


def _finding(rule: str, severity: str, line: int, message: str, remediation: str) -> Finding:
    return Finding(rule, severity, _PATH, line, message, remediation)


def _enum(value: object) -> str | None:
    if not isinstance(value, str) or not value.isascii() or len(value) > _MAX_ENUM:
        return None
    return value.strip().lower()


def _firewall_enabled(value: object) -> bool | None:
    if type(value) is bool:
        return value
    flag = _enum(value)
    if flag == "true":
        return True
    if flag == "false":
        return False
    # Do not interpret integer enum serialization as a Boolean.
    return None


def _firewall(data: dict | None) -> tuple[list[Finding], bool]:
    if data is None or _enum(data.get("policy_store")) != "activestore":
        return [], True
    profiles = data.get("profiles")
    if profiles is None:
        return [], True
    if not isinstance(profiles, list) or len(profiles) > _MAX_PROFILES:
        raise _invalid()
    findings = []
    seen = set()
    incomplete = False
    for line, profile in enumerate(profiles, start=1):
        if not isinstance(profile, dict):
            raise _invalid()
        profile_key = _enum(profile.get("Name"))
        if profile_key not in _PROFILES:
            incomplete = True
            continue
        if profile_key in seen:
            raise _invalid()
        seen.add(profile_key)
        label = _PROFILES[profile_key]
        enabled = _firewall_enabled(profile.get("Enabled"))
        action = _enum(profile.get("DefaultInboundAction"))
        if enabled is None:
            incomplete = True
        elif not enabled:
            findings.append(_finding("WINDOWS-FIREWALL-DISABLED", "high", line,
                                     f"Windows Firewall is disabled for the {label} profile when that profile is in use.",
                                     "Enable the firewall through its authoritative policy and review any managed exceptions."))
        elif action == "allow":
            findings.append(_finding("WINDOWS-FIREWALL-INBOUND-ALLOW", "high", line,
                                     f"The enabled Windows Firewall {label} profile sets the default inbound action to Allow.",
                                     "Use Block by default and add explicit inbound rules for required traffic."))
        elif action != "block":
            incomplete = True
        if enabled is True and _firewall_enabled(profile.get("LogBlocked")) is False:
            findings.append(_finding("WINDOWS-FIREWALL-DROP-LOGGING-OFF", "low", line,
                                     f"Windows Firewall dropped packet logging is disabled for the {label} profile.",
                                     "Enable dropped packet logging or verify equivalent network visibility."))
    return findings, incomplete or seen != set(_PROFILES)


def _defender(data: dict | None) -> tuple[list[Finding], bool]:
    if data is None:
        return [], True
    mode = _enum(data.get("AMRunningMode"))
    if mode in _SECONDARY:
        return [_finding("WINDOWS-DEFENDER-OTHER-MODE", "low", 1,
                         "This snapshot reports a Defender mode that does not establish primary antivirus coverage.",
                         "Verify the actual primary product and its protection state with the authorized endpoint inventory.")], True
    if mode != "normal":
        return [], True
    findings = []
    incomplete = False
    for field, rule, message in _DEFENDER_FLAGS:
        status = data.get(field)
        if type(status) is not bool:
            incomplete = True
        elif not status:
            findings.append(_finding(rule, "high", 1, message,
                                     "Verify the report and restore the expected protection through the authorized management policy."))
    if data.get("AntivirusEnabled") is True:
        for field, rule, message in _OPTIONAL_DEFENDER_FLAGS:
            if data.get(field) is False:
                findings.append(_finding(rule, "medium", 1, message,
                                         "Restore the expected protection through the authorized management policy."))
        age = data.get("AntivirusSignatureAge")
        if type(age) is int and 7 < age <= 65535:
            findings.append(_finding("WINDOWS-DEFENDER-SIGNATURES-STALE", "medium", 1,
                                     "Defender Antivirus reports signatures more than seven days old or never updated.",
                                     "Verify the configured security intelligence update channel and confirm updates succeed."))
    return findings, incomplete


def check_windows_snapshot(data: dict) -> list[Finding]:
    """Check a single capture without invoking any Windows command or host."""
    if not isinstance(data, dict):
        raise _invalid()
    sections = []
    for key in ("firewall", "defender"):
        value = data.get(key)
        if value is not None and not isinstance(value, dict):
            raise _invalid()
        sections.append(value)
    firewall, firewall_gap = _firewall(sections[0])
    defender, defender_gap = _defender(sections[1])
    findings = firewall + defender
    if firewall_gap or defender_gap:
        findings.append(_finding("WINDOWS-SNAPSHOT-INCOMPLETE", "medium", 1,
                                 "Selected firewall or primary antivirus controls cannot be determined from this snapshot.",
                                 "Provide all three ActiveStore profiles and verified status of the primary antivirus; do not treat omissions as secure defaults."))
    return findings
