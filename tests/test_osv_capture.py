"""Exercise OSV query capture through fake responses, without network I/O."""

import json
import unittest
from email.message import Message
from http.client import HTTPResponse, IncompleteRead
from io import BytesIO
from unittest.mock import Mock, patch

from aidefender.osv_capture import CaptureError, capture_queries, fetch_public_osv


MODIFIED = "2026-08-03T19:21:58.245896125Z"
PACKAGE = ("PyPI", "sample-name", "1.2.3")
OTHER = ("npm", "@sample/app", "1.0.0-rc.2")


def advisory(identifier="OSV-TEST-1", modified=MODIFIED):
    return {"id": identifier, "modified": modified}


def body(package=PACKAGE):
    ecosystem, name, version = package
    return {"queries": [{"version": version, "package": {"name": name, "ecosystem": ecosystem}}]}


class CaptureQueries(unittest.TestCase):
    def test_exact_package_versions_and_ordered_response(self):
        fetch = Mock(return_value={"results": [{"vulns": [advisory("OSV-TEST-3"), advisory()]}, {}]})
        result = capture_queries({OTHER, PACKAGE}, fetch)
        fetch.assert_called_once_with({"queries": body()["queries"] + body(OTHER)["queries"]})
        self.assertEqual(result, [
            {"ecosystem": "PyPI", "name": "sample-name", "version": "1.2.3",
             "advisories": [advisory(), advisory("OSV-TEST-3")]},
            {"ecosystem": "npm", "name": "@sample/app", "version": "1.0.0-rc.2", "advisories": []},
        ])

    def test_same_id_across_packages_is_preserved(self):
        fetch = Mock(return_value={"results": [{"vulns": [advisory()]}, {"vulns": [advisory()]}]})
        self.assertEqual([row["advisories"] for row in capture_queries({PACKAGE, OTHER}, fetch)],
                         [[advisory()], [advisory()]])

    def test_large_sets_use_bounded_nonempty_batches(self):
        def responder(request):
            return {"results": [{} for _ in request["queries"]]}

        fetch = Mock(side_effect=responder)
        packages = {("npm", f"sample-{index:03}", "1.0.0") for index in range(105)}
        rows = capture_queries(packages, fetch)
        self.assertEqual([len(call.args[0]["queries"]) for call in fetch.call_args_list], [50, 50, 5])
        self.assertEqual([(row["ecosystem"], row["name"], row["version"]) for row in rows], sorted(packages))

    def test_invalid_queries_rejected_before_fetching(self):
        fetch = Mock()
        cases = (set(), {PACKAGE, ("npm", "foo", "*")}, {("npm", "foo", ">=1")},
                 {("npm", "foo", "1.x")}, {("npm", "foo", "1 - 2")}, {("npm", "*", "1")},
                 {("npm", "foo\nbar", "1")}, {("npm", "foo", 1)}, {("npm", "foo")},
                 {("npm", "a" * 257, "1")})
        for invalid in cases:
            with self.subTest(invalid=invalid), self.assertRaises(CaptureError):
                capture_queries(invalid, fetch)
        with patch("aidefender.osv_capture.MAX_CAPTURE_QUERIES", 1), self.assertRaises(CaptureError):
            capture_queries({PACKAGE, OTHER}, fetch)
        fetch.assert_not_called()

    def test_response_requires_one_recognized_row_for_every_query(self):
        for response in (
            None, {}, [], {"results": {}}, {"results": []}, {"results": [{}, {}]},
            {"results": [None]}, {"results": [[]]}, {"results": [{"vulns": None}]},
            {"results": [{"vulns": {}}]}, {"results": [{"error": "ignored"}]},
            {"results": [{}], "truncated": True}, {"results": [{"vulns": [], "truncated": True}]},
        ):
            with self.subTest(response=response), self.assertRaises(CaptureError):
                capture_queries({PACKAGE}, Mock(return_value=response))

    def test_per_query_pagination_is_rejected_even_without_vulnerabilities(self):
        for row in (
            {"next_page_token": "next"}, {"next_page_token": "", "vulns": []},
            {"next_page_token": None}, {"nextPageToken": "next", "vulns": [advisory()]},
        ):
            with self.subTest(row=row), self.assertRaisesRegex(CaptureError, "paginated"):
                capture_queries({PACKAGE}, Mock(return_value={"results": [row]}))

    def test_malformed_advisory_or_duplicate_ids_fail_closed(self):
        for vulns in (
            [None], ["OSV-TEST-1"], [{"id": "OSV-TEST-1"}], [{"modified": MODIFIED}],
            [advisory("OSV-TEST/path")], [advisory(modified="2026-02-31T12:00:00Z")],
            [advisory(modified="2026-01-01T00:00:00+00:00")],
            [advisory(modified="2026-01-01T00:00:00.1234567890Z")],
            [advisory(), advisory()], [advisory(), advisory(modified="2026-09-11T00:00:00Z")],
        ):
            with self.subTest(vulns=vulns), self.assertRaises(CaptureError):
                capture_queries({PACKAGE}, Mock(return_value={"results": [{"vulns": vulns}]}))

    def test_advisory_limits_apply_to_each_row_and_the_complete_capture(self):
        row = {"vulns": [advisory(), advisory("OSV-TEST-2")]}
        with patch("aidefender.osv_capture._MAX_ROW_ADVISORIES", 1), self.assertRaises(CaptureError):
            capture_queries({PACKAGE}, Mock(return_value={"results": [row]}))
        with patch("aidefender.osv_capture._MAX_CAPTURE_ADVISORIES", 3), self.assertRaises(CaptureError):
            capture_queries({PACKAGE, OTHER}, Mock(return_value={"results": [row, row]}))

    def test_later_failed_batch_raises_without_returning_partial_rows(self):
        fetch = Mock(side_effect=[{"results": [{}]}, TimeoutError("unsafe message")])
        with patch("aidefender.osv_capture._BATCH_SIZE", 1), self.assertRaises(CaptureError) as raised:
            capture_queries({PACKAGE, OTHER}, fetch)
        self.assertNotIn("unsafe message", str(raised.exception))
        self.assertEqual(fetch.call_count, 2)

    def test_time_budget_covers_last_response_and_stops_before_next_fetch(self):
        fetch = Mock(return_value={"results": [{}]})
        clock = Mock(side_effect=[0, 0, 120])
        with patch("aidefender.osv_capture._BATCH_SIZE", 1), self.assertRaisesRegex(CaptureError, "time budget"):
            capture_queries({PACKAGE, OTHER}, fetch, clock=clock)
        fetch.assert_called_once()

    def test_time_budget_covers_validation_before_returning(self):
        fetch = Mock(return_value={"results": [{}]})
        clock = Mock(side_effect=[0, 0, 119, 120])
        with self.assertRaisesRegex(CaptureError, "time budget"):
            capture_queries({PACKAGE}, fetch, clock=clock)


class PublicOSVTransport(unittest.TestCase):
    def setUp(self):
        patcher = patch("aidefender.osv_capture.HTTPSConnection")
        self.connection_factory = patcher.start()
        self.addCleanup(patcher.stop)
        self.connection = self.connection_factory.return_value
        self.response = self.connection.getresponse.return_value
        self.response.__enter__.return_value = self.response
        self.response.status = 200
        self.response.headers = Message()
        self.response.headers["Content-Type"] = "application/json; charset=utf-8"
        self.response.read.return_value = b'{"results":[{}]}'

    def test_post_uses_only_fixed_https_endpoint_and_known_fields(self):
        self.response.headers["Content-Length"] = str(len(self.response.read.return_value))
        self.assertEqual(fetch_public_osv(body()), {"results": [{}]})
        self.connection_factory.assert_called_once_with("api.osv.dev", timeout=10)
        args, kwargs = self.connection.request.call_args
        self.assertEqual(args, ("POST", "/v1/querybatch"))
        self.assertEqual(json.loads(kwargs["body"]), body())
        self.assertEqual(kwargs["headers"]["Accept-Encoding"], "identity")
        self.connection.close.assert_called_once()

    def test_invalid_outbound_payload_does_not_open_connection(self):
        for request in ({"queries": []}, {"queries": body()["queries"], "extra": "token"},
                        {"queries": [{"commit": "deadbeef"}]}, {"queries": [{"package": {}, "version": "1"}]}):
            with self.subTest(request=request), self.assertRaises(CaptureError):
                fetch_public_osv(request)
        self.connection_factory.assert_not_called()

    def test_redirect_or_error_status_is_never_followed_or_read(self):
        self.response.headers["Location"] = "https://example.invalid/elsewhere"
        for status in (301, 307, 400, 429, 500):
            self.connection.reset_mock()
            self.response.status = status
            with self.subTest(status=status), self.assertRaises(CaptureError):
                fetch_public_osv(body())
            self.connection.request.assert_called_once()
            self.response.read.assert_not_called()
            self.connection.close.assert_called_once()

    def test_duplicate_keys_invalid_json_and_non_utf8_are_rejected(self):
        for raw in (b'{"results":[{}],"results":[{}]}',
                    b'{"results":[{"vulns":[],"vulns":[]}]}', b'{"results":[NaN]}',
                    b'{"results":[{"vulns":[', b'{"results":[\x80]}'):
            self.response.read.return_value = raw
            with self.subTest(raw=raw), self.assertRaises(CaptureError):
                fetch_public_osv(body())

    def test_unexpected_content_type_or_encoding_is_rejected(self):
        self.response.headers["Content-Encoding"] = "gzip"
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())
        del self.response.headers["Content-Encoding"]
        self.response.headers.replace_header("Content-Type", "text/html")
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())
        self.response.read.assert_not_called()

    def test_response_length_is_limited_and_truncation_detected(self):
        with patch("aidefender.osv_capture._MAX_RESPONSE_BYTES", 16):
            self.response.read.return_value = b" " * 17
            with self.assertRaises(CaptureError):
                fetch_public_osv(body())
            self.response.read.assert_called_once_with(17)
            self.response.read.reset_mock()
            self.response.headers["Content-Length"] = "17"
            with self.assertRaises(CaptureError):
                fetch_public_osv(body())
            self.response.read.assert_not_called()
        self.response.headers.replace_header("Content-Length", "17")
        self.response.read.return_value = b'{"results":[{}]}'
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())

    def test_conflicting_http_framing_is_rejected_before_reading(self):
        self.response.headers["Content-Length"] = "15"
        self.response.headers["Transfer-Encoding"] = "chunked"
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())
        del self.response.headers["Transfer-Encoding"]
        self.response.headers["Content-Length"] = "15"
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())
        self.response.read.assert_not_called()

    def test_truncated_chunked_read_becomes_a_capture_error(self):
        self.response.headers["Transfer-Encoding"] = "chunked"
        self.response.read.side_effect = IncompleteRead(b'{"results":[')
        with self.assertRaises(CaptureError):
            fetch_public_osv(body())
        self.connection.close.assert_called_once()

    def test_standard_http_parser_detects_short_or_incomplete_framed_content(self):
        content = b'{"results":[{}]}'
        prefix = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        for header, payload, expected in (
            (b"Content-Length: 16", content, {"results": [{}]}),
            (b"Content-Length: 17", content, None),
            (b"Transfer-Encoding: chunked", b"10\r\n" + content + b"\r\n0\r\n\r\n", {"results": [{}]}),
            (b"Transfer-Encoding: chunked", b"10\r\n" + content + b"\r\n", None),
        ):
            with self.subTest(header=header, expected=expected):
                wire = BytesIO(prefix + header + b"\r\n\r\n" + payload)
                response = HTTPResponse(Mock(makefile=Mock(return_value=wire)))
                response.begin()
                self.connection.getresponse.return_value = response
                if expected is None:
                    with self.assertRaises(CaptureError):
                        fetch_public_osv(body())
                else:
                    self.assertEqual(fetch_public_osv(body()), expected)


if __name__ == "__main__":
    unittest.main()
