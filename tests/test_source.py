import unittest

from aidefender.source import scan_source


class SourceScanTests(unittest.TestCase):
    def test_python_aliases_and_line_numbers(self):
        source = """import pickle as serializer
from subprocess import run as invoke
from requests import get as fetch
from flask import Flask as Application
from tempfile import mktemp
import yaml as y
app = Application(__name__)
serializer.loads(received)
invoke(args, shell=True)
fetch(address, verify=False)
app.run(debug=True)
mktemp()
y.load(payload, y.UnsafeLoader)
eval(expression)
"""
        actual = {finding.line: finding.rule for finding in scan_source(r"backend\server.PY", source)}
        self.assertEqual(actual, {
            8: "SRC.PY.UNSAFE_DESERIALIZE",
            9: "SRC.PY.SHELL",
            10: "SRC.TLS.VERIFICATION_DISABLED",
            11: "SRC.PY.INTERACTIVE_DEBUG",
            12: "SRC.PY.TEMPFILE_RACE",
            13: "SRC.PY.UNSAFE_YAML",
            14: "SRC.PY.DYNAMIC_CODE",
        })

    def test_python_conservative_negative_controls(self):
        source = """import pickle
import ssl
import yaml
import subprocess
def worker(pickle, eval):
    return pickle.loads(data), eval(message)
def request():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    subprocess.run(args)
    yaml.load(config, yaml.SafeLoader)
    return [eval(value) for eval in trusted_transforms]
fixed = eval("1 + 1")
text = "pickle.loads(data) and exec(expression)"
# subprocess.run(args, shell=True)
"""
        self.assertFalse(scan_source("main.py", source))

    def test_python_explicit_client_tls_bypass(self):
        source = """import httpx
import requests
from ssl import SSLContext, PROTOCOL_TLS_CLIENT, CERT_NONE
caller = requests.Session()
caller.verify = False
client = httpx.AsyncClient(verify=False)
tls = SSLContext(PROTOCOL_TLS_CLIENT)
tls.verify_mode = CERT_NONE
"""
        actual = [finding.line for finding in scan_source("main.py", source)]
        self.assertEqual(actual, [5, 6, 8])

    def test_python_report_does_not_contain_argument_values(self):
        source = "exec(builder('sanitized fixture marker'))"
        finding, = scan_source("report.py", source)
        self.assertNotIn("sanitized fixture marker", repr(finding))

    def test_invalid_or_unsupported_source_is_ignored(self):
        self.assertFalse(scan_source("main.py", "def ("))
        self.assertFalse(scan_source("text.txt", "eval(variable)"))

    def test_token_scanner_detects_deliberate_weakening(self):
        cases = {
            "app.ts": ('// process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"\n'
                       'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";', 2),
            "app.go": ('package app\nimport cryptotls "crypto/tls"\n'
                       'var config = &cryptotls.Config{InsecureSkipVerify: true}', 3),
            "html.php": ('curl_setopt($request, CURLOPT_SSL_VERIFYPEER, false);\n'
                         '<?php curl_setopt($request, CURLOPT_SSL_VERIFYPEER, false); ?>', 2),
            "app.rb": ('# ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE\n'
                       'ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE', 2),
            "input.c": ('/* gets(nevermind); */\ngets(buffer);', 2),
        }
        for path, (source, line) in cases.items():
            with self.subTest(path=path):
                result, = scan_source(path, source)
                self.assertEqual(result.line, line)
                self.assertEqual(result.severity, "high")

    def test_token_scanner_ignores_comments_strings_and_safe_options(self):
        cases = {
            "app.js": '''var sample = 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";';
// process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0" + version;
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";''',
            "app.go": '''package app
import "crypto/tls"
var secure = &tls.Config{InsecureSkipVerify: false}
var local = &OtherConfig{InsecureSkipVerify: true}''',
            "app.php": '<?php curl_setopt($request, CURLOPT_SSL_VERIFYPEER, true);',
            "app.rb": 'ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER',
            "app.cpp": 'reader.gets(buffer); puts("gets(buffer);");',
        }
        for path, source in cases.items():
            with self.subTest(path=path):
                self.assertFalse(scan_source(path, source))

    def test_java_reports_literal_hostname_bypasses_only_on_known_tls_apis(self):
        source = """import javax.net.ssl.HttpsURLConnection;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
class Runner {
  void build() {
    HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
    javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier((name, s) -> { return true; });
    builder.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);
    HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> hostname.equals(testName));
    CustomConnection.setDefaultHostnameVerifier((hostname, session) -> true);
  }
}
"""
        actual = scan_source("Runner.java", source)
        self.assertEqual([finding.line for finding in actual], [5, 6, 7])
        self.assertTrue(all("hostname verification" in finding.message for finding in actual))

    def test_java_ignores_text_blocks_comments_and_unresolved_receivers(self):
        source = '''import javax.net.ssl.HttpsURLConnection;
class Runner {
  String sample = """
    HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
    """;
  // HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
  /* HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true); */
  void build() {
    custom.HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
  }
}
'''
        self.assertFalse(scan_source("Runner.java", source))
        self.assertFalse(scan_source("Other.java",
                                     "HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);"))
        escaped_comment = r"""import javax.net.ssl.HttpsURLConnection;
\u002f\u002f HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
"""
        self.assertFalse(scan_source("Escaped.java", escaped_comment))

    def test_csharp_explicit_accept_any_callback_and_opaque_string_forms(self):
        source = '''using System.Net.Http;
var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
};
handler.ServerCertificateCustomValidationCallback = global::System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
var raw = """
    handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
    """;
var verbatim = @"sample ""quoted text"" handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;";
var formatted = $@"example {Pick("sample", "text")} handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;";
// handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
var retainedAsData = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
'''
        actual = [finding.line for finding in scan_source("Transport.cs", source)]
        self.assertEqual(actual, [4, 6])

    def test_node_literal_inline_tls_options_with_exact_module_bindings(self):
        source = '''import * as netTls from "node:tls";
const rootHttps = require("node:https");
netTls.connect({ host: "example.invalid", rejectUnauthorized: false });
rootHttps.request({
    "rejectUnauthorized": false,
    callbackOptions: { unrelated: true },
});
const agent = new rootHttps.Agent({ ...oldOptions, rejectUnauthorized: false });
rootHttps.get({ rejectUnauthorized: false, ...policy });
rootHttps.get({ rejectUnauthorized: false, rejectUnauthorized: true });
rootHttps.get({ rejectUnauthorized: false, get rejectUnauthorized() { return true; } });
rootHttps.get({ options: { rejectUnauthorized: false } });
externalAgent.request({ rejectUnauthorized: false });
'''
        actual = [finding.line for finding in scan_source("Tls.ts", source)]
        self.assertEqual(actual, [3, 5, 8])

    def test_node_ignores_literal_examples_and_other_namespaces(self):
        source = '''import tls from "node:tls";
import client from "some-package";
const regex = /tls.connect({rejectUnauthorized: false})/;
const example = 'tls.connect({rejectUnauthorized: false})';
const documentation = \x60tls.connect({rejectUnauthorized: false})\x60;
// tls.connect({rejectUnauthorized: false});
// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
client.connect({rejectUnauthorized: false});
outer.process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
'''
        self.assertFalse(scan_source("transport.js", source))
