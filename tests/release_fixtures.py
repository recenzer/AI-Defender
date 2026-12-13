"""Local command and fixture helpers shared by paired release checks."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile

from aidefender.cli import main


def invoke(*args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(map(str, args)))
    return code, out.getvalue(), err.getvalue()


def scan_text(name, content):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        code, output, error = invoke("scan", folder, "--strict", "--format", "json")
        if error:
            raise AssertionError(error)
        return code, json.loads(output)


def check_pair(test, rule, name, unsafe, fixed, *, line=None, missing=b"\xff"):
    with test.subTest(rule=rule, state="reported"):
        code, report = scan_text(name, unsafe)
        test.assertFalse(report["incomplete"], report)
        test.assertEqual([item["rule"] for item in report["findings"]], [rule])
        finding = report["findings"][0]
        test.assertEqual(code, int(finding["severity"] in {"high", "critical"}))
        test.assertEqual(finding["path"], name)
        if line is not None:
            test.assertEqual(finding["line"], line)
        test.assertTrue(finding["message"] and finding["remediation"])
    with test.subTest(rule=rule, state="corrected"):
        code, report = scan_text(name, fixed)
        test.assertEqual((code, report["incomplete"], report["findings"]), (0, False, []))
    with test.subTest(rule=rule, state="unavailable"):
        code, report = scan_text(name, missing)
        test.assertEqual((code, report["incomplete"], report["findings"]), (2, True, []))
