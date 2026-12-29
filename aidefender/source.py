"""Conservative source checks. Findings identify code to review, not exploitability."""

import ast
from bisect import bisect_right
from collections import Counter
from itertools import zip_longest
from pathlib import PurePosixPath
import re

from .framework_source import (
    check_flask_assignment, check_framework_call, django_framework_findings, flask_boolean_override,
)
from .model import Finding
from .html_review import scan_html
from .web_config import django_web_findings
from .route_review import express_route_review, python_route_review
from .python_sql import scan_sql_scope, sql_constructor
from .python_source_checks import (
    CONSTRUCTORS as _SECURITY_CONSTRUCTORS, check_python_assignment, check_python_call,
)


_REQUEST_METHODS = frozenset({
    "delete", "get", "head", "options", "patch", "post", "put", "request", "send",
})
_SUBPROCESS_METHODS = frozenset({
    "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "run",
})
_DESERIALIZERS = frozenset({
    "cloudpickle.load", "cloudpickle.loads", "dill.load", "dill.loads",
    "joblib.load", "marshal.load", "marshal.loads", "pickle.load", "pickle.loads",
    "_pickle.load", "_pickle.loads",
})
_BUILTINS = {"eval": "builtins.eval", "exec": "builtins.exec"}
_CLIENT_CONSTRUCTORS = {
    **_SECURITY_CONSTRUCTORS,
    "flask.Flask": "@flask", "flask.app.Flask": "@flask",
    "fastapi.FastAPI": "@asgi", "fastapi.applications.FastAPI": "@asgi",
    "starlette.applications.Starlette": "@asgi",
    "httpx.AsyncClient": "@httpx", "httpx.Client": "@httpx",
    "requests.Session": "@requests", "requests.sessions.Session": "@requests",
    "ssl.SSLContext": "@ssl", "ssl.create_default_context": "@ssl",
}

_TLS_MESSAGE = "This code explicitly disables or bypasses TLS verification."
_TLS_REMEDIATION = "Keep certificate and hostname verification enabled. Configure a trusted CA if needed."


class _Bindings(ast.NodeVisitor):
    """Collect direct bindings without crossing a lexical scope."""

    def __init__(self):
        self.imports: dict[str, set[str]] = {}
        self.writes: Counter[str] = Counter()
        self.assignments: list[tuple[str, ast.AST]] = []

    def _import(self, name: str, origin: str) -> None:
        self.imports.setdefault(name, set()).add(origin)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".", 1)[0]
            self._import(alias.asname or root, alias.name if alias.asname else root)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            if node.level or not node.module:
                self.writes[name] += 1
            else:
                self._import(name, f"{node.module}.{alias.name}")

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.writes[node.id] += 1

    def visit_Assign(self, node: ast.Assign) -> None:
        self.assignments.extend(
            (target.id, node.value) for target in node.targets if isinstance(target, ast.Name)
        )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.assignments.append((node.target.id, node.value))
        self.generic_visit(node)

    def visit_With(self, node: ast.With | ast.AsyncWith) -> None:
        self.assignments.extend(
            (item.optional_vars.id, item.context_expr) for item in node.items
            if isinstance(item.optional_vars, ast.Name)
        )
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.writes[node.name] += 1

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        pass

    visit_ListComp = visit_Lambda
    visit_SetComp = visit_Lambda
    visit_DictComp = visit_Lambda
    visit_GeneratorExp = visit_Lambda

    def visit_Global(self, node: ast.Global) -> None:
        self.writes.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.writes[node.name] += 1
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.writes[node.name] += 1
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.writes[node.rest] += 1
        self.generic_visit(node)


def _origin(node: ast.AST | None, names: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        root = _origin(node.value, names)
        if root:
            return f"{root}.{node.attr}"
    if isinstance(node, ast.Call):
        return _CLIENT_CONSTRUCTORS.get(_origin(node.func, names))
    return None


def _keyword(node: ast.Call, name: str) -> ast.AST | None:
    return next((arg.value for arg in node.keywords if arg.arg == name), None)


def _literal_is(node: ast.AST | None, value: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _fixed_code(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def _visible_names(inherited, bindings):
    visible = {name: origin for name, origin in inherited.items()
               if name not in bindings.writes and name not in bindings.imports}
    for name, origins in bindings.imports.items():
        if len(origins) == 1 and not bindings.writes[name]:
            visible[name] = next(iter(origins))
    return visible


class _PythonScanner(ast.NodeVisitor):
    def __init__(self, path: str):
        self.path = path
        self.findings: list[Finding] = []
        self.names = dict(_BUILTINS)
        self.class_parent = None
        self.sql_names = {"str": "builtins.str"}
        self.sql_class_parent = None

    def _add(self, node: ast.AST, rule: str, severity: str, message: str, remediation: str):
        self.findings.append(Finding(
            rule=rule, severity=severity, path=self.path,
            line=node.lineno, message=message, remediation=remediation,
        ))

    def _framework_origin(self, node: ast.AST | None) -> str | None:
        return _origin(node, self.names)

    def _visit_scope(self, body: list[ast.AST], arguments: ast.arguments | None = None, *, is_class=False):
        bindings = _Bindings()
        for item in body:
            bindings.visit(item)
        if arguments is not None:
            params = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
            params.extend(arg for arg in (arguments.vararg, arguments.kwarg) if arg is not None)
            bindings.writes.update(arg.arg for arg in params)
        inherited, class_parent = self.names, self.class_parent
        parent = inherited if class_parent is None else class_parent
        inherited_sql, sql_class_parent = self.sql_names, self.sql_class_parent
        sql_parent = inherited_sql if sql_class_parent is None else sql_class_parent
        self.names = _visible_names(parent, bindings)
        self.class_parent = parent if is_class else None
        self.sql_names = _visible_names(sql_parent, bindings)
        self.sql_class_parent = sql_parent if is_class else None
        sql_context = {name: origin for name, origin in self.sql_names.items() if name not in bindings.imports}
        for name, value in bindings.assignments:
            if bindings.writes[name] == 1 and name not in bindings.imports and isinstance(value, ast.Call):
                instance = _CLIENT_CONSTRUCTORS.get(_origin(value.func, self.names))
                if instance:
                    self.names[name] = instance
                database = sql_constructor(value, _origin(value.func, self.sql_names))
                if database:
                    self.sql_names[name] = database
        try:
            try:
                self.findings.extend(scan_sql_scope(self.path, body, sql_context, arguments, sql_parent))
            except RecursionError:
                pass
            for item, following in zip_longest(body, body[1:]):
                if flask_boolean_override(item, following):
                    self.visit_Assign(item, check_flask=False)
                else:
                    self.visit(item)
        finally:
            self.names = inherited
            self.class_parent = class_parent
            self.sql_names, self.sql_class_parent = inherited_sql, sql_class_parent

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_scope(node.body)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for item in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
            if item is not None:
                self.visit(item)
        self._visit_scope(node.body, node.args)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for item in [*node.bases, *node.keywords, *node.decorator_list]:
            self.visit(item)
        self._visit_scope(node.body, is_class=True)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_scope([node.body], node.args)

    def _visit_comprehension(self, node) -> None:
        inherited, class_parent = self.names, self.class_parent
        self.names = dict(inherited if class_parent is None else class_parent)
        self.class_parent = None
        try:
            for index, generator in enumerate(node.generators):
                if index == 0:
                    names = self.names
                    self.names, self.class_parent = inherited, class_parent
                    self.visit(generator.iter)
                    self.names, self.class_parent = names, None
                else:
                    self.visit(generator.iter)
                for target in ast.walk(generator.target):
                    if isinstance(target, ast.Name):
                        self.names.pop(target.id, None)
                for condition in generator.ifs:
                    self.visit(condition)
            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                self.visit(node.value)
            else:
                self.visit(node.elt)
        finally:
            self.names, self.class_parent = inherited, class_parent

    visit_ListComp = _visit_comprehension
    visit_DictComp = _visit_comprehension
    visit_SetComp = _visit_comprehension
    visit_GeneratorExp = _visit_comprehension

    def visit_Call(self, node: ast.Call) -> None:
        function = _origin(node.func, self.names)
        argument = node.args[0] if node.args else _keyword(node, "source")
        if function in _BUILTINS.values() and argument is not None and not _fixed_code(argument):
            self._add(node, "SRC.PY.DYNAMIC_CODE", "high",
                      "This call executes code from a value that the scan cannot prove constant.",
                      "Use explicit command or data handling. Do not evaluate externally supplied strings.")
        if function in _DESERIALIZERS:
            self._add(node, "SRC.PY.UNSAFE_DESERIALIZE", "high",
                      "This deserializer is unsafe for input that is not trusted.",
                      "Use a data-only format and validate the shape of the decoded data.")
        loader = _keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
        if function == "yaml.unsafe_load" or (
            function == "yaml.load"
            and _origin(loader, self.names) in {"yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader"}
        ):
            self._add(node, "SRC.PY.UNSAFE_YAML", "high",
                      "This YAML loader permits unsafe object construction.",
                      "Use safe_load and validate the resulting data against the expected schema.")
        if function:
            self._check_explicit_settings(node, function, argument)
            check_framework_call(self._add, self._framework_origin, node, function)
            check_python_call(self._add, self._framework_origin, node, function)
        self.generic_visit(node)

    def _check_explicit_settings(self, node: ast.Call, function: str, argument: ast.AST | None) -> None:
        package, _, method = function.rpartition(".")
        if ((package == "subprocess" and method in _SUBPROCESS_METHODS
             and (_literal_is(_keyword(node, "shell"), True) or method in {"getoutput", "getstatusoutput"}))
                or function == "os.system"):
            self._add(node, "SRC.PY.SHELL", "medium" if _fixed_code(argument) else "high",
                      "This call invokes a shell rather than passing arguments directly to a program.",
                      "Use a fixed executable and pass arguments as a list without invoking a shell.")
        python_http = package in {"requests", "requests.api", "@requests", "httpx", "@httpx"}
        if (
            python_http and method in _REQUEST_METHODS and _literal_is(_keyword(node, "verify"), False)
        ) or (function in {"httpx.Client", "httpx.AsyncClient"}
              and _literal_is(_keyword(node, "verify"), False)) or function == "ssl._create_unverified_context":
            self._add(node, "SRC.TLS.VERIFICATION_DISABLED", "high", _TLS_MESSAGE, _TLS_REMEDIATION)
        if ((function == "@flask.run" and _literal_is(_keyword(node, "debug"), True))
                or (function in {"werkzeug.debug.DebuggedApplication", "werkzeug.DebuggedApplication"}
                    and _literal_is(_keyword(node, "evalex"), True))):
            self._add(node, "SRC.PY.INTERACTIVE_DEBUG", "high",
                      "This server configuration explicitly enables an interactive debugger.",
                      "Disable the debugger outside an isolated local development environment.")
        if function in {"fastapi.FastAPI", "fastapi.applications.FastAPI", "starlette.applications.Starlette"}:
            debug = _keyword(node, "debug")
            if function == "starlette.applications.Starlette" and node.args:
                debug = node.args[0]
            if _literal_is(debug, True):
                self._add(node, "SRC.PY.ASGI_DEBUG", "medium",
                          "This ASGI application explicitly enables debug tracebacks in error responses.",
                          "Disable debug mode in any environment that serves untrusted clients.")
        if function == "tempfile.mktemp":
            self._add(node, "SRC.PY.TEMPFILE_RACE", "medium",
                      "This call picks a temporary path without creating the file atomically.",
                      "Create the file atomically with NamedTemporaryFile or mkstemp.")

    def visit_Assign(self, node: ast.Assign, *, check_flask=True) -> None:
        if check_flask:
            for target in node.targets:
                check_flask_assignment(self._add, self._framework_origin, target, node.value)
        for target in node.targets:
            check_python_assignment(self._add, self._framework_origin, target, node.value)
        for target in node.targets:
            if self._tls_assignment(target, node.value):
                self._add(node, "SRC.TLS.VERIFICATION_DISABLED", "high", _TLS_MESSAGE, _TLS_REMEDIATION)
                break
        self.generic_visit(node)

    def _tls_assignment(self, target: ast.expr, value: ast.expr) -> bool:
        name = _origin(target, self.names)
        return ((name == "@ssl.verify_mode" and _origin(value, self.names) == "ssl.CERT_NONE")
                or (name in {"@ssl.check_hostname", "@requests.verify"} and _literal_is(value, False)))

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            check_flask_assignment(self._add, self._framework_origin, node.target, node.value)
            check_python_assignment(self._add, self._framework_origin, node.target, node.value)
            if self._tls_assignment(node.target, node.value):
                self._add(node, "SRC.TLS.VERIFICATION_DISABLED", "high", _TLS_MESSAGE, _TLS_REMEDIATION)
        self.generic_visit(node)


def _django_settings(path: str, tree: ast.Module) -> list[Finding]:
    filename = PurePosixPath(path.replace("\\", "/").lower())
    in_settings_dir = filename.parent.name == "settings"
    if not (in_settings_dir or filename.stem == "settings" or filename.stem.startswith("settings_")):
        return []
    variant = filename.stem.removeprefix("settings_")
    production = variant in {"prod", "production"} or variant.endswith(("_prod", "_production"))
    if variant in {"dev", "development", "local", "test", "testing"}:
        return []

    settings = {}
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            for alias in statement.names:
                if alias.name == "*":
                    settings.clear()
                else:
                    settings.pop(alias.asname or alias.name.split(".", 1)[0], None)
            continue
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets = (statement.target,)
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                settings[target.id] = statement.value

    apps = settings.get("INSTALLED_APPS")
    django_apps = isinstance(apps, (ast.List, ast.Tuple)) and any(
        isinstance(app, ast.Constant) and isinstance(app.value, str) and app.value.startswith("django.")
        for app in apps.elts
    )
    production_overlay = production and in_settings_dir and any(
        isinstance(statement, ast.ImportFrom) and statement.level == 1 and statement.module == "base"
        and any(alias.name == "*" for alias in statement.names) for statement in tree.body
    )
    if not (django_apps or production_overlay) and not ({"ROOT_URLCONF", "INSTALLED_APPS"} <= settings.keys()
                                or {"ROOT_URLCONF", "WSGI_APPLICATION"} <= settings.keys()
                                or {"ROOT_URLCONF", "ASGI_APPLICATION"} <= settings.keys()):
        return []

    hosts = settings.get("ALLOWED_HOSTS")
    wildcard = isinstance(hosts, (ast.List, ast.Tuple)) and any(
        isinstance(item, ast.Constant) and item.value == "*" for item in hosts.elts
    )
    secret = settings.get("SECRET_KEY")
    checks = (
        ("DEBUG", _literal_is(settings.get("DEBUG"), True), "SRC.DJANGO.DEBUG", "high" if production else "medium",
         "Django settings explicitly enable debug error pages.", "Set DEBUG to False for deployed settings."),
        ("ALLOWED_HOSTS", wildcard, "SRC.DJANGO.WILDCARD_HOSTS", "medium",
         "Django settings include a wildcard in ALLOWED_HOSTS.", "List the intended hostnames explicitly or enforce host validation in trusted middleware."),
        ("SECRET_KEY", isinstance(secret, ast.Constant) and isinstance(secret.value, str) and bool(secret.value),
         "SRC.DJANGO.LITERAL_SECRET_KEY", "high" if production else "medium",
         "Django settings contain a literal signing key.", "Load SECRET_KEY from a protected environment variable or secret store."),
        ("SESSION_COOKIE_SECURE", _literal_is(settings.get("SESSION_COOKIE_SECURE"), False),
         "SRC.DJANGO.SESSION_COOKIE_INSECURE", "medium",
         "Django settings explicitly permit the session cookie over HTTP.", "Use HTTPS and set SESSION_COOKIE_SECURE to True."),
        ("CSRF_COOKIE_SECURE", _literal_is(settings.get("CSRF_COOKIE_SECURE"), False),
         "SRC.DJANGO.CSRF_COOKIE_INSECURE", "medium",
         "Django settings explicitly permit the CSRF cookie over HTTP.", "Use HTTPS and set CSRF_COOKIE_SECURE to True."),
    )
    findings = [Finding(rule, severity, path, settings[name].lineno, message, remediation)
                for name, unsafe, rule, severity, message, remediation in checks if unsafe]
    findings.extend(django_framework_findings(path, settings))
    findings.extend(django_web_findings(path, settings))
    return findings


_TOKEN = re.compile(
    r"""(?P<skip>//[^\r\n]*|/\*[\s\S]*?\*/|\#[^\r\n]*|<!--[\s\S]*?-->)"""
    r"""|(?P<string>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60)"""
    r"""|(?P<word>[A-Za-z_][A-Za-z_0-9]*|[0-9]+|\?>|::|=>|&&|\|\||===|!==|==|!=|[^\s])"""
)
_PHP_OPEN = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)
_JS_REGEX = re.compile(r"/(?![*/])(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\\\]\r\n])*\]|[^/\\[\r\n])+/[a-zA-Z]*")
_C_SHARP_RAW = re.compile(r'\${0,16}("{3,})')


def _java_text_block_end(text: str, start: int) -> int:
    position = start + 3
    while True:
        closing = text.find('"""', position)
        if closing < 0:
            return len(text)
        preceding = closing
        while preceding > position and text[preceding - 1] == "\\":
            preceding -= 1
        if (closing - preceding) % 2 == 0:
            return closing + 3
        position = closing + 1


def _c_sharp_literal_end(text: str, start: int, nesting: int = 0) -> int | None:
    """Skip C# raw and prefixed strings, including their interpolation expressions."""
    raw = _C_SHARP_RAW.match(text, start)
    if raw:
        quotes = raw[1]
        closing = text.find(quotes, raw.end())
        return len(text) if closing == -1 else closing + len(quotes)
    opener = next((value for value in ('@$"', '$@"', '@"', '$"') if text.startswith(value, start)), None)
    if opener is None:
        return None
    if nesting >= 16:
        return len(text)

    verbatim = "@" in opener
    interpolated = "$" in opener
    depth = 0
    cursor = start + len(opener)
    while cursor < len(text):
        symbol = text[cursor]
        if depth:
            child = _c_sharp_literal_end(text, cursor, nesting + 1)
            if child is not None:
                cursor = child
                continue
            if symbol in {'"', "'"} or text.startswith(("//", "/*"), cursor):
                literal = _TOKEN.match(text, cursor)
                if literal is None or literal.lastgroup not in {"skip", "string"}:
                    return len(text)
                cursor = literal.end()
                continue
            if symbol == "{":
                depth += 1
            elif symbol == "}":
                depth -= 1
        elif symbol == "\\" and not verbatim:
            cursor += 2
            continue
        elif symbol == '"':
            if not verbatim or not text.startswith('""', cursor):
                return cursor + 1
            cursor += 2
            continue
        elif symbol == "{" and interpolated:
            if text.startswith("{{", cursor):
                cursor += 2
                continue
            depth = 1
        cursor += 1
    return len(text)


def _tokens(text: str, language: str) -> list[tuple[str, int]]:
    starts = [match.start() for match in re.finditer("\n", text)]
    tokens = []
    start = 0
    while start < len(text):
        if language == "php":
            opening = _PHP_OPEN.search(text, start)
            if not opening:
                break
            start = opening.end()
        while match := _TOKEN.search(text, start):
            position, value = match.start(), match.group()
            start = match.end()
            if language == "php" and value == "?>":
                # Do not let a pattern match across a mixed HTML/PHP boundary.
                tokens.append(("", bisect_right(starts, position) + 1))
                break
            if match.lastgroup == "skip":
                continue
            end = None
            if language == "java" and text.startswith('"""', position):
                end = _java_text_block_end(text, position)
            elif language == "csharp":
                end = _c_sharp_literal_end(text, position)
            elif language == "js" and value == "/":
                # Ambiguous slash syntax is treated conservatively. Mask a
                # possible regex rather than reporting its contents as code.
                regex = _JS_REGEX.match(text, position)
                if regex:
                    end = regex.end()
            if end is not None:
                tokens.append(("", bisect_right(starts, position) + 1))
                start = end
                continue
            tokens.append((value, bisect_right(starts, position) + 1))
        else:
            break
    return tokens


_LANGUAGES = {
    ".c": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".h": "c", ".hpp": "c",
    ".go": "go", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".php": "php", ".rb": "ruby",
    ".java": "java", ".cs": "csharp",
}


_JAVA_HTTPS = ["javax", ".", "net", ".", "ssl", ".", "HttpsURLConnection"]
_JAVA_NOOP_TYPES = (
    ["org", ".", "apache", ".", "http", ".", "conn", ".", "ssl", ".", "NoopHostnameVerifier"],
    ["org", ".", "apache", ".", "hc", ".", "client5", ".", "http", ".", "ssl", ".", "NoopHostnameVerifier"],
)
_CS_HTTPCLIENT = ["System", ".", "Net", ".", "Http", ".", "HttpClientHandler"]
_JS_MODULES = {
    '"https"': "https", "'https'": "https", '"node:https"': "https", "'node:https'": "https",
    '"tls"': "tls", "'tls'": "tls", '"node:tls"': "tls", "'node:tls'": "tls",
    '"express-session"': "express-session", "'express-session'": "express-session",
}
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
_VITE_CONFIG_FILES = {f"vite.config.{extension}" for extension in ("js", "mjs", "cjs", "ts", "mts", "cts")}
_NEXT_CONFIG_FILES = {"next.config.js", "next.config.mjs", "next.config.ts"}


def _contains(values: list[str], pattern: list[str]) -> bool:
    return any(values[offset:offset + len(pattern)] == pattern for offset in range(len(values)))


def _java_hostname_bypass(values: list[str], index: int, imported: bool) -> bool:
    receiver = index - 2
    if receiver < 0 or values[receiver:index] != ["HttpsURLConnection", "."]:
        return False
    first = index - len(_JAVA_HTTPS) - 1
    qualified = first >= 0 and values[first:index - 1] == _JAVA_HTTPS
    simple = imported and (receiver == 0 or values[receiver - 1] != ".")
    if not (qualified or simple):
        return False
    prefix = values[index + 1:index + 8]
    if (len(prefix) != 7 or prefix[:2] != ["(", "("] or prefix[3] != ","
            or prefix[5:] != [")", "-"] or not _IDENTIFIER.fullmatch(prefix[2])
            or not _IDENTIFIER.fullmatch(prefix[4]) or values[index + 8:index + 9] != [">"]):
        return False
    start = index + 9
    return values[start:start + 2] == ["true", ")"] or values[start:start + 6] == [
        "{", "return", "true", ";", "}", ")",
    ]


def _apache_hostname_bypass(values: list[str], index: int, imported: bool) -> bool:
    suffix = [".", "INSTANCE", ")"]
    start = index + 2
    if values[index + 1:index + 2] != ["("]:
        return False
    names = (*_JAVA_NOOP_TYPES, ["NoopHostnameVerifier"]) if imported else _JAVA_NOOP_TYPES
    return any(values[start:start + len(parts) + len(suffix)] == [*parts, *suffix] for parts in names)


def _c_sharp_certificate_bypass(values: list[str], index: int, imported: bool) -> bool:
    if values[index + 1:index + 2] != ["="]:
        return False
    start = index + 2
    names = (_CS_HTTPCLIENT, ["global", "::", *_CS_HTTPCLIENT])
    if imported:
        names = (*names, ["HttpClientHandler"])
    suffix = [".", "DangerousAcceptAnyServerCertificateValidator"]
    for parts in names:
        end = start + len(parts) + len(suffix)
        if values[start:end] == [*parts, *suffix] and values[end:end + 1] in [
            [";"], [","], ["}"], [")"],
        ]:
            return True
    return False


def _node_bindings(values: list[str], tokens: list[tuple[str, int]]) -> dict[str, str]:
    candidates: dict[str, set[str]] = {}
    declarations = Counter()
    depth = 0
    local_require = any(value == "require" and (values[index + 1:index + 2] == ["="]
                        or index and values[index - 1] in {"const", "let", "var", "import", "function"})
                        for index, value in enumerate(values))
    for index, value in enumerate(values):
        depth += (value in {"{", "(", "["}) - (value in {"}", ")", "]"})
        if value in {"const", "let", "var", "function", "class"} and index + 1 < len(values):
            declarations[values[index + 1]] += 1
        if (value == "const" and len(values) > index + 6
                and values[index + 2:index + 5] == ["=", "require", "("]
                and values[index + 6] == ")"):
            alias, module = values[index + 1], values[index + 5]
        elif value == "import" and values[index + 1:index + 3] == ["*", "as"] and len(values) > index + 5:
            if values[index + 4] != "from":
                continue
            alias, module = values[index + 3], values[index + 5]
        elif value == "import" and len(values) > index + 3 and values[index + 2] == "from":
            alias, module = values[index + 1], values[index + 3]
        else:
            continue
        origin = _JS_MODULES.get(module)
        if origin == "express-session":
            if depth or values[index + 1:index + 3] == ["*", "as"]:
                continue
            if value == "const" and (local_require or index + 7 < len(values)
                    and values[index + 7] not in {";", ","}
                    and not (tokens[index + 7][1] > tokens[index + 6][1]
                             and _IDENTIFIER.fullmatch(values[index + 7]))):
                continue
        if origin and _IDENTIFIER.fullmatch(alias):
            candidates.setdefault(alias, set()).add(origin)
    return {alias: next(iter(origins)) for alias, origins in candidates.items()
            if len(origins) == 1 and declarations[alias] <= 1}


def _node_object_fields(values: list[str], start: int) -> tuple[dict[str, tuple[int, int]], int] | None:
    """Return final explicit properties and the closing index in a bounded inline object."""
    if values[start:start + 1] != ["{"]:
        return None
    fields = {}
    property_start = start + 1
    closers = {"[": "]", "(": ")", "{": "}"}
    stack = ["}"]
    for index in range(start + 1, min(len(values), start + 512)):
        token = values[index]
        if len(stack) == 1 and token in {",", "}"}:
            property_tokens = values[property_start:index]
            if property_tokens and (property_tokens[0] in {"[", "."} or "\\" in property_tokens[0]):
                # A later spread or computed property can override the value.
                fields.clear()
            elif property_tokens:
                key_index = int(len(property_tokens) > 1 and property_tokens[0] in {"get", "set", "async", "*"}
                                and property_tokens[1] not in {":", "("})
                key = property_tokens[key_index].strip("\"'")
                if key_index == 0 and property_tokens[1:2] == [":"]:
                    fields[key] = (property_start, index)
                elif key in {"[", "*"} or "\\" in key:
                    fields.clear()
                else:
                    fields.pop(key, None)
            if token == "}":
                return fields, index
            property_start = index + 1
        elif token in closers:
            stack.append(closers[token])
        elif token in {"]", ")", "}"}:
            if token != stack.pop():
                return None
    return None


def _vite_define_config_import(values: list[str], start: int) -> set[str]:
    opening = start + 1
    if values[opening + 1:opening + 3] == [",", "{"]:
        opening += 2
    if values[opening:opening + 1] != ["{"]:
        return set()
    try:
        closing = values.index("}", opening + 1)
    except ValueError:
        return set()
    if values[closing + 1:closing + 2] != ["from"] or values[closing + 2:closing + 3] not in [
        ['"vite"'], ["'vite'"],
    ]:
        return set()
    aliases = set()
    first = opening + 1
    for stop in range(first, closing + 1):
        if values[stop] not in {",", "}"}:
            continue
        binding = values[first:stop]
        if binding == ["defineConfig"]:
            aliases.add("defineConfig")
        elif len(binding) == 3 and binding[:2] == ["defineConfig", "as"] and _IDENTIFIER.fullmatch(binding[2]):
            aliases.add(binding[2])
        first = stop + 1
    return aliases


def _node_export_fields(
    name: str, tokens: list[tuple[str, int]], values: list[str], *, vite_wrapper: bool = False,
) -> dict[str, tuple[int, int]]:
    """Recognize a module-level export with a single, inline object as its value."""
    aliases = set()
    exports = []
    closers = {"[": "]", "(": ")", "{": "}"}
    stack = []
    esm_file = not name.endswith((".cjs", ".cts"))
    commonjs_file = not name.endswith((".mjs", ".mts"))
    for index, value in enumerate(values):
        if value in {'"', "'", "`"} or value.startswith("`") and "${" in value:
            # Interpolation can nest other template strings, which this lexer does not parse.
            return {}
        if not stack:
            if vite_wrapper and value == "import":
                aliases.update(_vite_define_config_import(values, index))
            elif esm_file and value == "export" and values[index + 1:index + 2] == ["default"]:
                exports.append((index + 2, True))
            elif commonjs_file and value == "module" and values[index + 1:index + 4] == [".", "exports", "="] and (
                index == 0 or values[index - 1] == ";"
            ):
                exports.append((index + 4, False))
        if value in closers:
            stack.append(closers[value])
        elif value in closers.values() and (not stack or stack.pop() != value):
            return {}
    if stack or len(exports) != 1:
        return {}
    start, esm = exports[0]
    if not esm and (values.count("module") != 1 or values.count("exports") != 1):
        return {}
    wrapped = esm and start < len(values) and values[start] in aliases and values[start + 1:start + 2] == ["("]
    result = _node_object_fields(values, start + 2 if wrapped else start)
    if not result:
        return {}
    fields, closing = result
    stop = closing + 1
    if wrapped:
        if values[stop:stop + 1] == [","]:
            stop += 1
        if values[stop:stop + 1] != [")"]:
            return {}
        stop += 1
    if (esm and name.endswith((".ts", ".mts")) and values[stop:stop + 1] == ["satisfies"]
            and stop + 1 < len(values) and _IDENTIFIER.fullmatch(values[stop + 1])):
        stop += 2
    if stop == len(values) or values[stop] == ";":
        return fields
    if tokens[stop - 1][1] < tokens[stop][1] and values[stop] in {
        "const", "let", "var", "export", "import", "function", "class",
    }:
        return fields
    return {}


def _node_literal_object(values: list[str], field: tuple[int, int] | None) -> dict[str, tuple[int, int]]:
    if not field:
        return {}
    result = _node_object_fields(values, field[0] + 2)
    return result[0] if result and result[1] == field[1] - 1 else {}


def _node_scalar(values, field):
    if field and field[1] - field[0] == 3:
        return values[field[0] + 2]
    return None


def _node_string(token):
    if token and token[0] in {"'", '"'} and token[0] == token[-1] and "\\" not in token:
        return token[1:-1]
    return ""


def _node_array(values, field):
    if not field:
        return
    start, stop = field[0] + 2, field[1] - 1
    if values[start:start + 1] != ["["] or values[stop:stop + 1] != ["]"]:
        return
    start += 1
    depth = 0
    for index in range(start, stop + 1):
        token = values[index]
        if not depth and token in {",", "]"}:
            if start < index:
                yield start, index
            start = index + 1
        depth += (token in {"{", "(", "["}) - (token in {"}", ")", "]"})


def _source_map_finding(path, tokens, field, setting):
    return Finding("SRC.WEB.PUBLIC_SOURCE_MAPS", "low", path, tokens[field[0]][1],
                   f"{setting} enables source maps for production client bundles.",
                   "Disable public source maps or store them privately for error symbolication.")


def _vite_findings(path: str, name: str, tokens: list[tuple[str, int]], values: list[str]) -> list[Finding]:
    fields = _node_export_fields(name, tokens, values, vite_wrapper=True)
    server = _node_literal_object(values, fields.get("server"))
    preview = _node_literal_object(values, fields.get("preview"))
    fs = _node_literal_object(values, server.get("fs"))
    findings = []

    def report_literal(
        option: tuple[int, int] | None, literal: list[str], rule: str, message: str, remediation: str,
    ) -> None:
        if option and values[option[0] + 2:option[1]] == literal:
            findings.append(Finding(rule, "high", path, tokens[option[0]][1], message, remediation))

    for section, options in (("server", server), ("preview", preview)):
        report_literal(options.get("allowedHosts"), ["true"], "SRC.VITE.ALLOWED_HOSTS_ALL",
                       f"Vite {section}.allowedHosts allows requests for any host.",
                       f"Set {section}.allowedHosts to an explicit list of trusted hosts.")
        report_literal(options.get("cors"), ["true"], "SRC.VITE.CORS_ALL_ORIGINS",
                       f"Vite {section}.cors allows CORS requests from any origin.",
                       f"Use a restrictive default CORS policy or set {section}.cors to list trusted origins.")
        cors = _node_literal_object(values, options.get("cors"))
        origin = cors.get("origin")
        if _node_string(_node_scalar(values, origin)) == "*":
            findings.append(Finding(
                "SRC.VITE.CORS_ALL_ORIGINS", "high", path, tokens[origin[0]][1],
                f"Vite {section}.cors.origin allows requests from any origin.",
                f"Use a restrictive default CORS policy or set {section}.cors to list trusted origins.",
            ))
        proxies = _node_literal_object(values, options.get("proxy"))
        for field in proxies.values():
            proxy = _node_literal_object(values, field)
            rewrite = proxy.get("rewriteWsOrigin")
            if _node_scalar(values, rewrite) == "true" and _node_scalar(values, proxy.get("ws")) == "true":
                findings.append(Finding(
                    "SRC.VITE.PROXY_WS_ORIGIN_REWRITTEN", "medium", path, tokens[rewrite[0]][1],
                    "A Vite WebSocket proxy rewrites Origin before forwarding the handshake.",
                    "Preserve the caller's Origin and enforce an allowlist on the upstream WebSocket server.",
                ))
            secure = proxy.get("secure")
            target = _node_string(_node_scalar(values, proxy.get("target")))
            if _node_scalar(values, secure) == "false" and target.startswith(("https://", "wss://")):
                findings.append(Finding("SRC.TLS.VERIFICATION_DISABLED", "high", path, tokens[secure[0]][1],
                                        _TLS_MESSAGE, _TLS_REMEDIATION))
    report_literal(fs.get("strict"), ["false"], "SRC.VITE.FS_STRICT_DISABLED",
                   "Vite config disables file-serving allowlist enforcement.",
                   "Enable server.fs.strict and limit server.fs.allow to directories the dev server needs.")
    report_literal(fs.get("deny"), ["[", "]"], "SRC.VITE.FS_DENY_EMPTY",
                   "Vite server.fs.deny replaces the built-in sensitive-file blocklist with an empty list.",
                   "Remove server.fs.deny to use the built-in list, or include its patterns in a custom list.")
    if _node_scalar(values, fs.get("strict")) != "false":
        for start, end in _node_array(values, fs.get("allow")):
            token = values[start] if end == start + 1 else ""
            directory = _node_string(token)
            windows_root = token[:1] in {"'", '"'} and re.fullmatch(r"[A-Za-z]:(?:/|\\\\)", token[1:-1])
            if directory == "/" or windows_root:
                findings.append(Finding(
                    "SRC.VITE.FS_ROOT_ALLOWED", "high", path, tokens[start][1],
                    "Vite permits file serving from a filesystem root.",
                    "Allow only project or workspace directories needed by the development server.",
                ))
                break
    build = _node_literal_object(values, fields.get("build"))
    sourcemap = build.get("sourcemap")
    mode = _node_scalar(values, sourcemap)
    if mode == "true" or _node_string(mode) == "inline":
        findings.append(_source_map_finding(path, tokens, sourcemap, "Vite build.sourcemap"))
    return findings


def _next_findings(path: str, name: str, tokens: list[tuple[str, int]], values: list[str]) -> list[Finding]:
    fields = _node_export_fields(name, tokens, values)
    images = _node_literal_object(values, fields.get("images"))
    findings = []
    local_ip = images.get("dangerouslyAllowLocalIP")
    if _node_scalar(values, local_ip) == "true":
        findings.append(Finding(
            "SRC.NEXT.IMAGE_LOCAL_IP_ENABLED", "high", path, tokens[local_ip[0]][1],
            "Next.js images.dangerouslyAllowLocalIP permits the built-in image optimizer to fetch from local IP addresses.",
            "Remove images.dangerouslyAllowLocalIP or set it to false. Restrict allowed image sources with remotePatterns.",
        ))
    sourcemap = fields.get("productionBrowserSourceMaps")
    if _node_scalar(values, sourcemap) == "true":
        findings.append(_source_map_finding(path, tokens, sourcemap, "Next.js productionBrowserSourceMaps"))
    experimental = _node_literal_object(values, fields.get("experimental"))
    actions = _node_literal_object(values, experimental.get("serverActions"))
    for start, end in _node_array(values, actions.get("allowedOrigins")):
        origin = _node_string(values[start]) if end == start + 1 else ""
        if origin.startswith(("*.", "**.")):
            findings.append(Finding(
                "SRC.NEXT.SERVER_ACTION_SUBDOMAIN_ORIGINS", "low", path, tokens[start][1],
                "Next.js server actions include wildcard subdomains in their trusted origin exceptions.",
                "List only the proxy hosts that need cross-origin access to server actions.",
            ))
            break
    loader = _node_scalar(values, images.get("loader"))
    if _node_scalar(values, images.get("unoptimized")) == "true" or (
        loader is not None and _node_string(loader) not in {"", "default"}
    ):
        return findings
    svg = images.get("dangerouslyAllowSVG")
    disposition = _node_string(_node_scalar(values, images.get("contentDispositionType")))
    if _node_scalar(values, svg) == "true" and disposition == "inline":
        findings.append(Finding(
            "SRC.NEXT.IMAGE_SVG_INLINE", "medium", path, tokens[svg[0]][1],
            "Next.js serves optimized SVG responses inline under the application origin.",
            "Disable SVG pass-through or require attachment disposition and apply a restrictive image CSP.",
        ))
    for start, end in _node_array(values, images.get("remotePatterns")):
        item = _node_object_fields(values, start)
        if not item or item[1] != end - 1:
            continue
        remote = item[0]
        if _node_string(_node_scalar(values, remote.get("hostname"))) == "**":
            findings.append(Finding(
                "SRC.NEXT.IMAGE_ALL_REMOTE_HOSTS", "medium", path, tokens[start][1],
                "A Next.js image remote pattern accepts any hostname.",
                "Specify the expected image providers and use a narrow path and query filter.",
            ))
        if _node_string(_node_scalar(values, remote.get("protocol"))) == "http":
            findings.append(Finding(
                "SRC.NEXT.IMAGE_REMOTE_CLEARTEXT", "medium", path, tokens[start][1],
                "A Next.js image remote pattern explicitly permits unencrypted image fetches.",
                "Use an HTTPS image origin and allow only the expected host and path.",
            ))
    return findings


def _node_tls_option(values: list[str], start: int) -> int | None:
    result = _node_object_fields(values, start)
    option = result[0].get("rejectUnauthorized") if result else None
    if option and values[option[0] + 2:option[1]] == ["false"]:
        return option[0]
    return None


def _node_literal_session_secret(values: list[str]) -> bool:
    def literal(parts: list[str]) -> bool:
        if len(parts) != 1:
            return False
        value = parts[0]
        return len(value) > 2 and value[0] == value[-1] and (
            value[0] in {"'", '"'} or value[0] == "`" and "${" not in value
        )

    if values[:1] != ["["] or values[-1:] != ["]"]:
        return literal(values)
    start = 1
    depth = 0
    found = False
    for index, value in enumerate(values[1:], start=1):
        if depth == 0 and value in {",", "]"}:
            found = literal(values[start:index]) or found
            if value == "]":
                return index == len(values) - 1 and found
            start = index + 1
        depth += (value in {"{", "(", "["}) - (value in {"}", ")", "]"})
    return False


def _node_session_findings(path: str, tokens: list[tuple[str, int]], values: list[str], start: int) -> list[Finding]:
    result = _node_object_fields(values, start)
    if not result:
        return []
    fields, end = result
    if values[end + 1:end + 2] != [")"] and values[end + 1:end + 3] != [",", ")"]:
        return []
    findings = []
    secret = fields.get("secret")
    if secret and _node_literal_session_secret(values[secret[0] + 2:secret[1]]):
        findings.append(Finding("SRC.JS.SESSION_LITERAL_SECRET", "high", path, tokens[secret[0]][1],
                                "Express-session uses a literal signing secret.",
                                "Load each session signing secret from a protected environment or secret store."))
    cookie = fields.get("cookie")
    options = _node_object_fields(values, cookie[0] + 2) if cookie else None
    if not options or options[1] != cookie[1] - 1:
        return findings
    for key, rule, severity, description, remediation in (
        ("secure", "SRC.JS.SESSION_COOKIE_INSECURE", "medium", "explicitly permits its cookie over HTTP",
         "Use HTTPS and set cookie.secure to true with a correctly configured proxy."),
        ("httpOnly", "SRC.JS.SESSION_COOKIE_JS_READABLE", "high", "explicitly allows JavaScript to read its cookie",
         "Keep cookie.httpOnly enabled for the session ID."),
    ):
        option = options[0].get(key)
        if option and values[option[0] + 2:option[1]] == ["false"]:
            findings.append(Finding(rule, severity, path, tokens[option[0]][1],
                                    f"Express-session {description}.", remediation))
    same_site = options[0].get("sameSite")
    if _node_string(_node_scalar(values, same_site)).casefold() == "none":
        findings.append(Finding(
            "SRC.JS.SESSION_COOKIE_CROSS_SITE", "medium", path, tokens[same_site[0]][1],
            "Express-session requests cross-site delivery for its session cookie.",
            "Use Lax or Strict when cross-site sessions are unnecessary.",
        ))
    domain = options[0].get("domain")
    if _node_string(_node_scalar(values, domain)).strip(". "):
        findings.append(Finding(
            "SRC.JS.SESSION_COOKIE_DOMAIN_SCOPE", "low", path, tokens[domain[0]][1],
            "Express-session sets an explicit cookie domain that includes its subdomains.",
            "Use a host-only session cookie unless the subdomains are trusted.",
        ))
    return findings


def _scan_tokens(path: str, text: str, language: str) -> list[Finding]:
    if language == "java" and re.search(r"\\u+[0-9a-fA-F]{4}", text):
        # Java translates these escapes before recognizing even comments.
        return []
    tokens = _tokens(text, language)
    values = [value for value, _ in tokens]
    findings = []
    go_tls_names = set()
    go_braces = []
    js_depth = 0
    if language == "js":
        node_modules = _node_bindings(values, tokens)
        name = PurePosixPath(path.replace("\\", "/")).name
        if name in _VITE_CONFIG_FILES:
            findings.extend(_vite_findings(path, name, tokens, values))
        elif name in _NEXT_CONFIG_FILES:
            findings.extend(_next_findings(path, name, tokens, values))
    if language == "java":
        java_https = _contains(values, ["import", *_JAVA_HTTPS, ";"])
        apache_noop = any(_contains(values, ["import", *parts, ";"]) for parts in _JAVA_NOOP_TYPES)
    if language == "csharp":
        c_sharp_http = _contains(values, ["using", "System", ".", "Net", ".", "Http", ";"])
    if language == "go":
        for index, value in enumerate(values):
            if value not in {'"crypto/tls"', '\x60crypto/tls\x60'}:
                continue
            previous = values[index - 1] if index else ""
            if previous not in {".", "_"}:
                alias = previous if re.fullmatch(r"[A-Za-z_]\w*", previous) and previous != "import" else "tls"
                if index and tokens[index - 1][1] != tokens[index][1]:
                    alias = "tls"
                go_tls_names.add(alias)

    def tls(index: int, *, hostname: bool = False) -> None:
        message = "This code explicitly bypasses TLS hostname verification." if hostname else _TLS_MESSAGE
        findings.append(Finding(
            rule="SRC.TLS.VERIFICATION_DISABLED", severity="high", path=path,
            line=tokens[index][1], message=message, remediation=_TLS_REMEDIATION,
        ))

    for index, value in enumerate(values):
        if language == "java":
            if (value == "setDefaultHostnameVerifier" and _java_hostname_bypass(values, index, java_https)
                    or value in {"setSSLHostnameVerifier", "setHostnameVerifier"}
                    and _apache_hostname_bypass(values, index, apache_noop)):
                tls(index, hostname=True)
        elif (language == "csharp" and value == "ServerCertificateCustomValidationCallback"
              and _c_sharp_certificate_bypass(values, index, c_sharp_http)):
            tls(index)
        elif language == "js" and value in node_modules:
            member = values[index + 1:index + 4]
            origin = node_modules[value]
            if origin == "express-session":
                receiver = index - 4
                before = values[receiver - 1] if receiver > 0 else ""
                statement_start = receiver == 0 or before in {";", "}"} or (
                    receiver > 0 and tokens[receiver - 1][1] < tokens[receiver][1]
                    and (before in {")", "]"} or _IDENTIFIER.fullmatch(before) or before[:1] in {"'", '"'})
                )
                if (js_depth == 1 and receiver >= 0 and statement_start and values[index - 3:index] == [".", "use", "("]
                        and _IDENTIFIER.fullmatch(values[receiver]) and values[index + 1:index + 2] == ["("]):
                    findings.extend(_node_session_findings(path, tokens, values, index + 2))
            elif len(member) == 3 and member[0] == "." and member[2] == "(":
                allow = member[1] == "connect" if origin == "tls" else (
                    member[1] in {"get", "request"}
                    or member[1] == "Agent" and index > 0 and values[index - 1] == "new"
                )
                if allow and (index == 0 or values[index - 1] != "."):
                    option = _node_tls_option(values, index + 4)
                    if option is not None:
                        tls(option)
        if language == "js" and (index == 0 or values[index - 1] != ".") and values[index:index + 6] == [
            "process", ".", "env", ".", "NODE_TLS_REJECT_UNAUTHORIZED", "=",
        ] and values[index + 6:index + 7] in [["'0'"], ['"0"'], ['0']]:
            if index + 7 == len(values) or values[index + 7] in {";", "}", ")"} or (
                tokens[index + 7][1] > tokens[index + 6][1]
                and re.fullmatch(r"[A-Za-z_$][\w$]*", values[index + 7])
            ):
                tls(index)
        if language == "js":
            js_depth += (value in {"{", "(", "["}) - (value in {"}", ")", "]"})
        if go_tls_names:
            if value == "{":
                go_braces.append(index >= 3 and values[index - 3] in go_tls_names
                                 and values[index - 2:index] == [".", "Config"])
            elif value == "}" and go_braces:
                go_braces.pop()
            elif go_braces and go_braces[-1] and values[index:index + 3] == [
                "InsecureSkipVerify", ":", "true",
            ]:
                tls(index)
        if language == "php" and value.lower() == "curl_setopt":
            if values[index + 1:index + 3] == ["(", "$"] and values[index + 4:index + 5] == [","]:
                option, separator, literal, ending = (values[index + 5:index + 9] + [""] * 4)[:4]
                if separator == "," and ending == ")" and option.upper() in {
                    "CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST",
                } and literal.lower() in {"false", "0"}:
                    tls(index)
        if language == "ruby" and values[index:index + 7] == [
            "verify_mode", "=", "OpenSSL", "::", "SSL", "::", "VERIFY_NONE",
        ]:
            tls(index)
        if language == "c" and value == "gets" and values[index + 1:index + 2] == ["("]:
            previous = values[index - 1] if index else ""
            argument = values[index + 2:index + 3]
            if (
                previous not in {".", ">", ":", "#"} and argument
                and re.fullmatch(r"[A-Za-z_]\w*", argument[0])
                and values[index + 3:index + 5] == [")", ";"]
            ):
                findings.append(Finding(
                    rule="SRC.C.UNBOUNDED_READ", severity="high", path=path,
                    line=tokens[index][1], message="This input function has no buffer-length parameter.",
                    remediation="Use a bounded input routine and handle line truncation explicitly.",
                ))
    return findings


def scan_source(path: str, text: str, *, report_gaps: bool = False, project_routes=None) -> list[Finding]:
    """Return high-signal findings without embedding source contents in the report."""
    source_path = PurePosixPath(path.replace("\\", "/"))
    suffix = source_path.suffix.lower()
    if suffix in {".htm", ".html"}:
        return scan_html(path, text, report_gaps)
    if suffix in {".py", ".pyw"}:
        try:
            tree = ast.parse(text, filename=path)
            scanner = _PythonScanner(path)
            scanner.visit(tree)
            scanner.findings.extend(_django_settings(path, tree))
            scanner.findings.extend(python_route_review(path, tree))
            if project_routes is not None:
                project_routes.add(path, tree, text)
        except (SyntaxError, ValueError, RecursionError) as error:
            if report_gaps:
                # Parser diagnostics can include the original source line or a credential.
                line = max(1, getattr(error, "lineno", None) or 1)
                return [Finding("SCAN.INPUT.INCOMPLETE", "medium", path, line,
                                "Python source could not be fully parsed or inspected.",
                                "Check the syntax, Python version and nesting depth, then scan again.")]
            return []
        return scanner.findings
    language = "js" if source_path.name in _VITE_CONFIG_FILES else _LANGUAGES.get(suffix)
    if not language:
        return []
    findings = _scan_tokens(path, text, language)
    if language == "js" and "express" in text and "findById" in text:
        findings.extend(express_route_review(path, _tokens(text, "js")))
    return findings
