"""Literal flags in Android application manifests. Never load a DTD or external resource."""

from pathlib import PurePosixPath
from xml.parsers import expat

from .model import Finding


_ANDROID = "http://schemas.android.com/apk/res/android "


def scan_android(path: str, text: str) -> list[Finding]:
    parts = PurePosixPath(path.replace("\\", "/").lower()).parts
    if any(first == "src" and second in {"debug", "test", "androidtest"}
           for first, second in zip(parts, parts[1:])):
        return []
    parser = expat.ParserCreate(namespace_separator=" ")
    depth = 0
    application = None
    target_sdk = None

    def reject_dtd(*_):
        raise ValueError("Unsupported document type")

    def start(tag, attributes):
        nonlocal depth, application, target_sdk
        if depth == 0 and tag != "manifest" or depth > 64:
            raise ValueError("Unexpected manifest structure")
        if depth == 1 and tag == "application":
            if application is not None:
                raise ValueError("Ambiguous application")
            application = parser.CurrentLineNumber, attributes
        if depth == 1 and tag == "uses-sdk":
            target_sdk = attributes.get(_ANDROID + "targetSdkVersion")
        depth += 1

    def end(_):
        nonlocal depth
        depth -= 1

    parser.StartDoctypeDeclHandler = reject_dtd
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    try:
        parser.Parse(text, True)
    except (ValueError, expat.ExpatError):
        return [Finding("SCAN.INPUT.INCOMPLETE", "medium", path, max(1, parser.CurrentLineNumber),
                        "The Android manifest could not be inspected as a bounded XML document.",
                        "Validate the manifest and check the merged release manifest.")]
    if application is None:
        return []
    line, attrs = application
    results = []
    debuggable = attrs.get(_ANDROID + "debuggable")
    cleartext = attrs.get(_ANDROID + "usesCleartextTraffic")
    if any(value not in {None, "true", "false"} for value in (debuggable, cleartext)):
        results.append(Finding(
            "SCAN.INPUT.INCOMPLETE", "medium", path, line,
            "An explicit Android manifest security flag could not be resolved as a literal.",
            "Inspect the flag in the merged release manifest with build placeholders and resources resolved.",
        ))
    if debuggable == "true":
        results.append(Finding(
            "CFG-ANDROID-DEBUGGABLE", "high", path, line,
            "The application manifest explicitly enables debugging.",
            "Disable debugging in release builds and verify the merged release manifest.",
        ))
    # A Network Security Config replaces this switch on API 24+. For targets
    # 38+ the platform ignores it. The build system can override the target.
    if (cleartext == "true" and _ANDROID + "networkSecurityConfig" not in attrs
            and not (target_sdk and target_sdk.isdecimal() and (len(target_sdk) > 3 or int(target_sdk) >= 38))):
        results.append(Finding(
            "CFG-ANDROID-CLEARTEXT-TRAFFIC", "medium", path, line,
            "The manifest opts into clear-text traffic for clients and Android versions that honor this flag.",
            "Require HTTPS in the release build and verify the merged manifest and Network Security Config.",
        ))
    return results
