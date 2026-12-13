"""Capture positional replies to exact OSV package/version queries."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from http.client import HTTPException, HTTPResponse, HTTPSConnection
from time import monotonic

from .advisories import AdvisoryDataError, Package, _identifier, _text, _timestamp


MAX_CAPTURE_QUERIES = 5000
_BATCH_SIZE = 50
_MAX_ROW_ADVISORIES = 1000
_MAX_CAPTURE_ADVISORIES = 20_000
_MAX_RESPONSE_BYTES = 512 * 1024
_SOCKET_TIMEOUT = 10
_CAPTURE_SECONDS = 120
_HOST = "api.osv.dev"
_ROUTE = "/v1/querybatch"
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!~:-]{0,127}")
_WILDCARD_VERSION = re.compile(r"[vV]?(?:[0-9]+\.)*[xX](?:\.[xX])*")
_CONTENT_LENGTH = re.compile(r"[0-9]{1,10}")


class CaptureError(ValueError):
    """The capture could not return a complete valid result."""


def _validate_package(package: object) -> Package:
    if type(package) is not tuple or len(package) != 3:
        raise CaptureError("A query must specify an ecosystem, package name, and version")
    try:
        ecosystem = _text(package[0], "query ecosystem")
        name = _text(package[1], "query package name")
        version = _text(package[2], "query version")
    except AdvisoryDataError as error:
        raise CaptureError(str(error)) from None
    if (len(ecosystem) > 64 or len(name) > 256 or "*" in ecosystem or "*" in name
            or not _VERSION.fullmatch(version) or _WILDCARD_VERSION.fullmatch(version)):
        raise CaptureError("A query must specify a bounded exact package and version")
    return ecosystem, name, version


def _parse_advisories(row: object, remaining: int) -> list[dict[str, str]]:
    if type(row) is not dict:
        raise CaptureError("An OSV query result must be an object")
    if "next_page_token" in row or "nextPageToken" in row:
        raise CaptureError("OSV returned a paginated result and the capture is incomplete")
    if not row.keys() <= {"vulns"}:
        raise CaptureError("An OSV query result contains unrecognized fields")
    # The protobuf JSON response omits the repeated field when there are no hits.
    advisories = row.get("vulns", [])
    if type(advisories) is not list:
        raise CaptureError("OSV vulns must be an array")
    if len(advisories) > min(_MAX_ROW_ADVISORIES, remaining):
        raise CaptureError("OSV returned more advisories than the capture limit")
    by_id = {}
    for advisory in advisories:
        if type(advisory) is not dict or advisory.keys() != {"id", "modified"}:
            raise CaptureError("An OSV advisory must provide an ID and modification timestamp")
        try:
            identifier = _identifier(advisory["id"], "OSV advisory ID")
            modified = _text(advisory["modified"], "OSV advisory modification timestamp")
            if len(modified) > 30:
                raise CaptureError("An OSV timestamp exceeds nanosecond precision")
            _timestamp(modified, "OSV advisory modification timestamp")
        except AdvisoryDataError as error:
            raise CaptureError(str(error)) from None
        if identifier in by_id:
            raise CaptureError("An OSV query result contains duplicate advisory IDs")
        by_id[identifier] = {"id": identifier, "modified": modified}
    return [by_id[identifier] for identifier in sorted(by_id)]


def capture_queries(
    packages: set[Package] | frozenset[Package],
    fetch: Callable[[dict], object],
    *,
    clock: Callable[[], float] = monotonic,
) -> list[dict]:
    """Return sorted rows after every batch succeeds, with empty rows preserved.

    The version in each request is the literal inventory version. OSV controls
    how that version is matched to its upstream data. The capture has a shared
    elapsed-time limit checked before and after each injected fetch.
    """
    if not isinstance(packages, (set, frozenset)) or not 1 <= len(packages) <= MAX_CAPTURE_QUERIES:
        raise CaptureError(f"A capture must contain 1 to {MAX_CAPTURE_QUERIES} distinct package queries")
    deadline = clock() + _CAPTURE_SECONDS
    ordered = sorted(_validate_package(package) for package in packages)
    rows = []
    remaining = _MAX_CAPTURE_ADVISORIES
    for offset in range(0, len(ordered), _BATCH_SIZE):
        batch = ordered[offset:offset + _BATCH_SIZE]
        request = {"queries": [
            {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
            for ecosystem, name, version in batch
        ]}
        if clock() >= deadline:
            raise CaptureError("The OSV capture time budget expired")
        try:
            response = fetch(request)
        except CaptureError:
            raise
        except (OSError, ValueError, RecursionError):
            raise CaptureError("The OSV query failed before a complete response was available") from None
        if clock() >= deadline:
            raise CaptureError("The OSV capture time budget expired")
        if type(response) is not dict or response.keys() != {"results"} or type(response["results"]) is not list:
            raise CaptureError("OSV response must contain the query results array")
        results = response["results"]
        if len(results) != len(batch):
            raise CaptureError("The OSV result count does not match the query count")
        for (ecosystem, name, version), item in zip(batch, results, strict=True):
            advisories = _parse_advisories(item, remaining)
            remaining -= len(advisories)
            rows.append({"ecosystem": ecosystem, "name": name, "version": version, "advisories": advisories})
    if clock() >= deadline:
        raise CaptureError("The OSV capture time budget expired")
    return rows


def _validate_query_body(body: object) -> None:
    if type(body) is not dict or body.keys() != {"queries"} or type(body["queries"]) is not list:
        raise CaptureError("OSV requests must contain only a queries array")
    if not 1 <= len(body["queries"]) <= _BATCH_SIZE:
        raise CaptureError("An OSV request must contain a bounded nonempty batch")
    for query in body["queries"]:
        if type(query) is not dict or query.keys() != {"package", "version"}:
            raise CaptureError("OSV requests may only include exact package and version queries")
        package = query["package"]
        if type(package) is not dict or package.keys() != {"ecosystem", "name"}:
            raise CaptureError("OSV packages must specify only an ecosystem and name")
        _validate_package((package["ecosystem"], package["name"], query["version"]))


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CaptureError("The OSV response contains a duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_: str) -> None:
    raise CaptureError("The OSV response contains a non-JSON number")


def _read_response(response: HTTPResponse) -> object:
    if response.status != 200:
        raise CaptureError(f"OSV returned HTTP status {response.status}")
    headers = response.headers
    encodings = headers.get_all("Content-Encoding", [])
    if encodings and [encoding.strip().lower() for encoding in encodings] != ["identity"]:
        raise CaptureError("OSV returned an unsupported content encoding")
    if len(headers.get_all("Content-Type", [])) != 1 or headers.get_content_type() != "application/json":
        raise CaptureError("OSV did not return JSON content")
    lengths = headers.get_all("Content-Length", [])
    transfers = headers.get_all("Transfer-Encoding", [])
    if len(lengths) > 1 or (lengths and transfers):
        raise CaptureError("OSV returned conflicting HTTP framing")
    if transfers and [transfer.lower() for transfer in transfers] != ["chunked"]:
        raise CaptureError("OSV returned an unsupported HTTP transfer encoding")
    length = None
    if lengths:
        if not _CONTENT_LENGTH.fullmatch(lengths[0]):
            raise CaptureError("OSV returned an invalid HTTP body length")
        length = int(lengths[0])
        if length > _MAX_RESPONSE_BYTES:
            raise CaptureError("The OSV response exceeded the size limit")
    data = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(data) > _MAX_RESPONSE_BYTES:
        raise CaptureError("The OSV response exceeded the size limit")
    if length is not None and len(data) != length:
        raise CaptureError("The OSV response body was truncated")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except CaptureError:
        raise
    except (ValueError, RecursionError):
        raise CaptureError("The OSV response is not valid UTF-8 JSON") from None


def fetch_public_osv(body: dict) -> object:
    """Send one explicit POST to api.osv.dev over direct, verified HTTPS."""
    _validate_query_body(body)
    data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"}
    connection = HTTPSConnection(_HOST, timeout=_SOCKET_TIMEOUT)
    try:
        connection.request("POST", _ROUTE, body=data, headers=headers)
        with connection.getresponse() as response:
            return _read_response(response)
    except (OSError, HTTPException):
        raise CaptureError("The HTTPS query to OSV failed or returned an incomplete response") from None
    finally:
        connection.close()
