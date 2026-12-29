"""Review explicit security-relevant options in known Python APIs."""

import ast
from ipaddress import ip_address
import re
from urllib.parse import urlsplit

from .framework_source import _argument, _literal, _literal_fields, _literal_secret


CONSTRUCTORS = {
    "tarfile.open": "@tarfile",
    "tarfile.TarFile": "@tarfile",
    "tarfile.TarFile.open": "@tarfile",
    "paramiko.SSHClient": "@paramiko",
    "paramiko.client.SSHClient": "@paramiko",
    "http.client.HTTPConnection": "@http_connection",
    "http.client.HTTPSConnection": "@http_connection",
    "ftplib.FTP": "@ftp",
    "smtplib.SMTP": "@smtp",
    "smtplib.SMTP_SSL": "@smtp",
    "sqlite3.connect": "@sqlite",
    "sqlite3.dbapi2.connect": "@sqlite",
}

_LEGACY_TLS_VERSIONS = {
    "ssl.TLSVersion.SSLv3", "ssl.TLSVersion.TLSv1", "ssl.TLSVersion.TLSv1_1",
}
_LEGACY_TLS_PROTOCOLS = {
    "ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1",
}
_TLS_LEGACY = (
    "SRC.PY.TLS_LEGACY_VERSION", "medium",
    "This TLS setting explicitly permits a legacy protocol version.",
    "Require TLS 1.2 or newer and confirm compatibility with the expected peers.",
)
_FTP_PASSWORD = (
    "SRC.PY.FTP_PASSWORD_IN_CLEARTEXT", "high",
    "The standard FTP client receives an explicit password over an unencrypted control channel.",
    "Use SFTP or FTPS with verified peer identity. Rotate credentials transmitted over FTP.",
)
_TAR_UNFILTERED = (
    "SRC.PY.TAR_EXTRACTION_UNFILTERED", "high",
    "Tar extraction explicitly disables the data extraction safeguards.",
    "Use the data filter on supported Python versions and limit extraction to a dedicated directory.",
)
_HTTP_CLIENTS = {"requests", "requests.api", "@requests", "httpx", "@httpx"}
_HTTP_METHODS = {"delete", "get", "head", "options", "patch", "post", "put", "request"}


def _literal_integer(node):
    return node.value if isinstance(node, ast.Constant) and type(node.value) is int else None


def _remote_http(node):
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    try:
        address = urlsplit(node.value)
        host = address.hostname
    except ValueError:
        return False
    if address.scheme != "http" or not host:
        return False
    host = host.rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return not ip_address(host).is_loopback
    except ValueError:
        return True


def _header_value(headers, name):
    if isinstance(headers, ast.Dict):
        for key, value in zip(reversed(headers.keys), reversed(headers.values)):
            if not isinstance(key, ast.Constant):
                return None
            if isinstance(key.value, str) and key.value.casefold() == name:
                return value
    return None


def _check_transfer(add, call, function):
    owner, _, method = function.rpartition(".")
    if owner in _HTTP_CLIENTS and method in _HTTP_METHODS:
        url = _argument(call, "url", 1 if method == "request" else 0)
        auth = _argument(call, "auth")
        header = _header_value(_argument(call, "headers"), "authorization")
        if _remote_http(url) and (
            isinstance(auth, ast.Tuple) and len(auth.elts) == 2
            and all(not _literal(value, None) for value in auth.elts)
            or header is not None and not _literal(header, None) and not _literal(header, "")
        ):
            add(url, "SRC.PY.HTTP_AUTH_CLEARTEXT", "high",
                "The HTTP request supplies authorization over a cleartext connection.",
                "Use an HTTPS endpoint with verification enabled for authenticated requests.")
    if function in {"ftplib.FTP", "@ftp.login"}:
        password = _argument(call, "passwd", 2 if function == "ftplib.FTP" else 1)
        if password is not None and not isinstance(password, (ast.Starred, ast.Constant)):
            add(password, *_FTP_PASSWORD)
        elif _literal_secret(password):
            add(password, *_FTP_PASSWORD)
    if function in {"@http_connection.set_debuglevel", "@smtp.set_debuglevel"}:
        level = _argument(call, "debuglevel" if owner == "@smtp" else "level", 0)
        if (_literal_integer(level) or 0) > 0:
            if owner == "@smtp":
                add(level, "SRC.PY.SMTP_PROTOCOL_TRACE", "medium",
                    "SMTP protocol tracing can write authentication exchanges and message bodies to diagnostic output.",
                    "Disable protocol tracing outside isolated troubleshooting and remove sensitive trace logs.")
            else:
                add(level, "SRC.PY.HTTP_PROTOCOL_TRACE", "medium",
                    "HTTP client protocol tracing can write request headers and bodies to diagnostic output.",
                    "Disable protocol tracing where it could record private requests or credentials.")


def _check_xml(add, call, function):
    if function in {"lxml.etree.XMLParser", "lxml.etree.ETCompatXMLParser"}:
        entities = _argument(call, "resolve_entities")
        network = _argument(call, "no_network")
        huge_tree = _argument(call, "huge_tree")
        if _literal(entities, True):
            add(entities, "SRC.PY.XML_EXTERNAL_ENTITIES", "medium",
                "This lxml parser expressly permits external XML entity expansion.",
                "Disable entity resolution when parsing untrusted XML.")
        if _literal(network, False) and (
            any(_literal(_argument(call, name), True) for name in ("load_dtd", "dtd_validation", "attribute_defaults"))
            or _literal(entities, True)
        ):
            add(network, "SRC.PY.XML_NETWORK_REFERENCES", "medium",
                "This lxml parser permits network retrieval while parsing DTDs or resolving entities.",
                "Keep no_network enabled and use a local trusted resolver for required schemas.")
        if _literal(huge_tree, True):
            add(huge_tree, "SRC.PY.XML_PARSE_LIMITS_OFF", "medium",
                "The lxml huge_tree option relaxes parser limits for large or deeply nested XML.",
                "Keep parser limits enabled for untrusted XML and enforce a bounded input size.")


def _check_file_access(add, origin, call, function):
    if function in {"@tarfile.extract", "@tarfile.extractall"}:
        setting = _argument(call, "filter")
        if _literal(setting, "fully_trusted") or origin(setting) == "tarfile.fully_trusted_filter":
            add(setting, *_TAR_UNFILTERED)
    if function == "os.umask":
        mask = _argument(call, "mask", 0)
        bits = _literal_integer(mask)
        if bits is not None and 0 <= bits <= 0o777 and not bits & 0o002:
            add(mask, "SRC.PY.UMASK_WORLD_WRITE_ALLOWED", "medium",
                "The configured umask permits newly created objects to retain write permission for other users.",
                "Mask world-write permissions, and use a stricter mask such as 0o077 for private files.")
    if function in {"os.chmod", "os.fchmod"}:
        mode = _argument(call, "mode", 1)
        bits = _literal_integer(mode)
        if bits is not None and 0 <= bits <= 0o7777 and bits & 0o002:
            add(mode, "SRC.PY.FILE_WORLD_WRITABLE", "medium",
                "The requested mode grants write permission to other local users.",
                "Remove world-write permission and grant only the required owner or group access.")
    if function in {"http.server.HTTPServer", "http.server.ThreadingHTTPServer"}:
        address = _argument(call, "server_address", 0)
        handler = _argument(call, "RequestHandlerClass", 1)
        if (isinstance(address, ast.Tuple) and len(address.elts) == 2
                and any(_literal(address.elts[0], host) for host in ("", "0.0.0.0"))
                and origin(handler) == "http.server.SimpleHTTPRequestHandler"):
            add(address, "SRC.PY.FILE_SERVER_WILDCARD_BIND", "high",
                "The standard development file server binds all interfaces and serves a local directory.",
                "Bind local previews to loopback. Use a configured, authenticated server for remote access.")
    if function == "werkzeug.middleware.shared_data.SharedDataMiddleware":
        exports = _argument(call, "exports", 1)
        for path in _literal_fields(exports).values():
            if isinstance(path, ast.Constant) and isinstance(path.value, str) and (
                path.value == "/" or re.fullmatch(r"[a-zA-Z]:[\\/]", path.value)
            ):
                add(path, "SRC.PY.FILESYSTEM_ROOT_EXPORTED", "high",
                    "Werkzeug static middleware maps a filesystem root into the HTTP application.",
                    "Export only a dedicated public assets directory that contains no private files.")


def check_python_call(add, origin, call, function):
    _check_transfer(add, call, function)
    _check_xml(add, call, function)
    _check_file_access(add, origin, call, function)
    if function == "@paramiko.set_missing_host_key_policy":
        policy = _argument(call, "policy", 0)
        source = origin(policy.func if isinstance(policy, ast.Call) else policy)
        if source in {"paramiko.AutoAddPolicy", "paramiko.WarningPolicy",
                      "paramiko.client.AutoAddPolicy", "paramiko.client.WarningPolicy"}:
            add(policy, "SRC.PY.SSH_UNKNOWN_HOST_KEY_ACCEPTED", "high",
                "The SSH client accepts previously unknown host keys without verification.",
                "Use RejectPolicy and load expected host keys from a trusted known_hosts source.")
    if function in {"ssl.SSLContext", "ssl.wrap_socket", "ssl.get_server_certificate"}:
        keyword, index = {
            "ssl.SSLContext": ("protocol", 0),
            "ssl.wrap_socket": ("ssl_version", 5),
            "ssl.get_server_certificate": ("ssl_version", 1),
        }[function]
        protocol = _argument(call, keyword, index)
        if origin(protocol) in _LEGACY_TLS_PROTOCOLS:
            add(protocol, *_TLS_LEGACY)
    if function == "@sqlite.enable_load_extension":
        enabled = _argument(call, "enabled", 0)
        if _literal(enabled, True):
            add(enabled, "SRC.PY.SQLITE_NATIVE_EXTENSIONS_ON", "low",
                "The SQLite connection explicitly enables loading native library extensions.",
                "Enable extensions only on a dedicated trusted connection and disable loading after use.")
    if function in {"jinja2.Environment", "jinja2.environment.Environment"}:
        escaping = _argument(call, "autoescape", 16)
        if _literal(escaping, False):
            add(escaping, "SRC.PY.JINJA_AUTOESCAPE_OFF", "medium",
                "The Jinja environment explicitly disables automatic escaping.",
                "Enable HTML autoescaping for templates that can render untrusted values.")
    if function == "logging.config.listen":
        verify = _argument(call, "verify", 1)
        omitted = (verify is None and len(call.args) < 2
                   and not any(isinstance(arg, ast.Starred) for arg in call.args)
                   and all(arg.arg is not None for arg in call.keywords))
        if omitted or _literal(verify, None):
            add(call, "SRC.PY.LOGGING_LISTENER_UNVERIFIED", "high",
                "The logging configuration listener accepts data without a verification callback.",
                "Use a static configuration or verify and reject unauthenticated configuration data.")
    if function == "mysql.connector.connect":
        enabled = _argument(call, "allow_local_infile")
        if _literal(enabled, True):
            add(enabled, "SRC.PY.MYSQL_LOCAL_INFILE_ON", "medium",
                "The MySQL client explicitly allows the server to request client-local files.",
                "Disable allow_local_infile unless a trusted import flow requires it.")
    if function in {"aiohttp.web.Application", "aiohttp.web_app.Application"}:
        limit = _argument(call, "client_max_size")
        if _literal(limit, 0):
            add(limit, "SRC.PY.AIOHTTP_BODY_LIMIT_OFF", "medium",
                "The aiohttp application explicitly disables the request body size limit.",
                "Set a finite client_max_size and enforce matching upstream limits.")


def check_python_assignment(add, origin, target, value):
    destination = origin(target)
    if destination == "@ssl.keylog_filename" and _literal_secret(value):
        add(value, "SRC.PY.TLS_SESSION_KEYS_LOGGED", "high",
            "This SSL context writes session keys to a file that allows captured traffic to be decrypted.",
            "Disable TLS key logging in deployment and secure or remove existing key logs.")
    if destination in {"@ssl.minimum_version", "@ssl.maximum_version"} and origin(value) in _LEGACY_TLS_VERSIONS:
        add(value, *_TLS_LEGACY)
    if destination == "@tarfile.extraction_filter" and origin(value) == "tarfile.fully_trusted_filter":
        add(value, *_TAR_UNFILTERED)
