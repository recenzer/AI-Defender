"""Verify HTML review through the project CLI without fetching resources."""

import unittest

from aidefender.html_review import HTML_GUIDANCE
from release_fixtures import check_pair, scan_text


class HtmlReview(unittest.TestCase):
    def test_pairs(self):
        cases = {
            "SCRIPT_HTTP": '<SCRIPT SRC="http://example.test/a"></SCRIPT>',
            "STYLE_HTTP": '<link rel="alternate stylesheet" href="http://example.test/b">',
            "FRAME_HTTP": '<iframe src="http://example.test"></iframe>',
            "OBJECT_HTTP": '<object data="http://example.test/x"></object>',
            "EMBED_HTTP": '<embed src="http://example.test/c">',
            "FORM_HTTP": '<form action="http://example.test/login"></form>',
            "SUBMIT_HTTP": '<button formaction="http://example.test/save"></button>',
            "BASE_HTTP": '<base href="http://example.test/">',
            "REFRESH_HTTP": '<meta http-equiv="refresh" content="0; URL=http://example.test">',
            "PING_HTTP": '<a href="/" ping="http://example.test/stats">link</a>',
        }
        pairs = {key: (value, value.replace("http:", "https:")) for key, value in cases.items()}
        pairs.update({
            "PASSWORD_GET": ('<form><input type=password name=p>', '<form method=post><input type=password name=p>'),
            "PASSWORD_VALUE": ('<input type=password value="marker">', '<input type=password value="">'),
            "URL_PASSWORD": ('<a href="https://a:marker@example.test">', '<a href="https://example.test">'),
            "SANDBOX_ORIGIN": ('<iframe sandbox="allow-scripts allow-same-origin" src="/app">',
                               '<iframe sandbox="allow-scripts" src="/app">'),
            "SANDBOX_POPUPS": ('<iframe sandbox="allow-popups allow-popups-to-escape-sandbox">',
                               '<iframe sandbox="allow-popups">'),
            "SANDBOX_NAVIGATION": ('<iframe sandbox="allow-top-navigation">',
                                   '<iframe sandbox="allow-top-navigation-by-user-activation">'),
            "OPENER": ('<a href="//example.test" rel=opener target=_blank>',
                       '<a href="//example.test" rel=noopener target=_blank>'),
            "REFERRER": ('<meta name=referrer content=unsafe-url>', '<meta name=referrer content=no-referrer>'),
            "INTEGRITY": ('<script src="/a" integrity="sha256-YQ=="></script>',
                          '<script src="/a" integrity="sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="></script>'),
        })
        for key, header, value in (
            ("META_ANCESTORS", "Content-Security-Policy", "frame-ancestors 'none'"),
            ("META_SANDBOX", "Content-Security-Policy", "sandbox"),
            ("META_REPORT_URI", "Content-Security-Policy", "report-uri /reports"),
            ("META_REPORT_ONLY", "Content-Security-Policy-Report-Only", "default-src 'self'"),
            ("META_FRAME_OPTIONS", "X-Frame-Options", "DENY"),
            ("META_HSTS", "Strict-Transport-Security", "max-age=3600"),
        ):
            pairs[key] = (f'<meta http-equiv="{header}" content="{value}">',
                          '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">')
        self.assertEqual(len(pairs), 25)
        self.assertEqual(set(HTML_GUIDANCE), {"SRC.HTML." + key for key in pairs})
        for key, (unsafe, fixed) in pairs.items():
            check_pair(self, "SRC.HTML." + key, "index.html", "\n" + unsafe, fixed, line=2)

    def test_context_and_redaction(self):
        _, report = scan_text("index.HTM", """
            <!-- <input type=password value=comment> -->
            <script>const text = '<form action="http://example.test">'</script>
            <form><input type=password name=p disabled></form>
            <input type=password name=p value="{{ placeholder }}">
            <iframe src="https://example.test" sandbox="allow-same-origin allow-scripts"></iframe>
            <input type=password value="private-marker">""")
        self.assertEqual([f["rule"] for f in report["findings"]], ["SRC.HTML.PASSWORD_VALUE"])
        self.assertNotIn("private-marker", str(report))
