"""Track selected HTTP inputs through Python expressions into known SQL APIs."""

import ast
from dataclasses import dataclass

from .model import Finding


_SQLITE = "@sqlite-connection"
_SQLITE_CURSOR = "@sqlite-cursor"
_DJANGO = "@django-connection"
_DJANGO_CURSOR = "@django-cursor"
_ENGINE = "@sqlalchemy-engine"
_ENGINE_CONTEXT = "@sqlalchemy-engine-context"
_CONNECTION = "@sqlalchemy-connection"
_SESSION = "@sqlalchemy-session"
_SQL_TEXT = "@sqlalchemy-text"

SQL_CONSTRUCTORS = {
    "sqlite3.connect": _SQLITE,
    "sqlite3.dbapi2.connect": _SQLITE,
    "sqlalchemy.create_engine": _ENGINE,
    "sqlalchemy.engine.create_engine": _ENGINE,
    "sqlalchemy.ext.asyncio.create_async_engine": _ENGINE,
    "sqlalchemy.orm.Session": _SESSION,
    "sqlalchemy.ext.asyncio.AsyncSession": _SESSION,
}
_REQUEST_FIELDS = {
    "flask.request": {"args", "form", "values", "headers", "cookies", "json", "data", "view_args", "query_string"},
    "flask.globals.request": {"args", "form", "values", "headers", "cookies", "json", "data", "view_args", "query_string"},
    "django.http.HttpRequest": {"GET", "POST", "COOKIES", "headers", "body", "META"},
    "django.http.request.HttpRequest": {"GET", "POST", "COOKIES", "headers", "body", "META"},
    "fastapi.Request": {"query_params", "path_params", "headers", "cookies"},
    "starlette.requests.Request": {"query_params", "path_params", "headers", "cookies"},
}
_REQUEST_CALLS = {
    "flask.request.get_json", "flask.request.get_data", "flask.globals.request.get_json", "flask.globals.request.get_data",
    "fastapi.Request.json", "fastapi.Request.form", "fastapi.Request.body",
    "starlette.requests.Request.json", "starlette.requests.Request.form", "starlette.requests.Request.body",
}
_REQUEST_ANNOTATIONS = {"django.http.HttpRequest", "django.http.request.HttpRequest",
                        "fastapi.Request", "starlette.requests.Request"}
_TEXT_HELPERS = {"strip", "lstrip", "rstrip", "lower", "upper", "casefold", "replace", "format", "format_map", "join"}
_SQL_KEYWORDS = {
    f"{_DJANGO_CURSOR}.execute": "sql", f"{_DJANGO_CURSOR}.executemany": "sql",
    f"{_CONNECTION}.exec_driver_sql": "statement",
    f"{_CONNECTION}.execute": "statement", f"{_SESSION}.execute": "statement",
}
_TEXT_EXECUTION = {f"{_CONNECTION}.execute", f"{_SESSION}.execute"}
_SQLITE_SINKS = {f"{receiver}.{method}" for receiver in (_SQLITE, _SQLITE_CURSOR)
                 for method in ("execute", "executemany", "executescript")}


@dataclass(frozen=True, slots=True)
class _Value:
    origin: str = ""
    from_http: bool = False


_UNKNOWN = _Value()
_HTTP = _Value(from_http=True)


def _combined(values):
    found = False
    for value in values:
        found |= value.from_http
    return _HTTP if found else _UNKNOWN


def _merge(left, right):
    return _Value(left.origin if left.origin == right.origin else "", left.from_http or right.from_http)


def sql_constructor(call: ast.Call, origin: str | None) -> str | None:
    if origin in {"sqlite3.connect", "sqlite3.dbapi2.connect"} and (
            len(call.args) > 5 or any(key.arg in {None, "factory"} for key in call.keywords) or
            any(isinstance(arg, ast.Starred) for arg in call.args)):
        return None
    return SQL_CONSTRUCTORS.get(origin)


class _Flow:
    def __init__(self, path: str):
        self.path = path
        self.findings: list[Finding] = []

    def block(self, body, state):
        for item in body:
            if not self.statement(item, state):
                return False
        return True

    def statement(self, item, state):
        if isinstance(item, ast.Assign):
            result = self.value(item.value, state)
            for target in item.targets:
                self.bind(target, result, state)
        elif isinstance(item, ast.AnnAssign) and item.value is not None:
            self.bind(item.target, self.value(item.value, state), state)
        elif isinstance(item, ast.AugAssign):
            values = [self.value(item.target, state), self.value(item.value, state)]
            self.bind(item.target, _combined(values) if isinstance(item.op, (ast.Add, ast.Mod)) else _UNKNOWN, state)
        elif isinstance(item, ast.If):
            self.value(item.test, state)
            return self.branch(item, state)
        elif isinstance(item, (ast.With, ast.AsyncWith)):
            for entry in item.items:
                result = self.value(entry.context_expr, state)
                if result.origin == _ENGINE_CONTEXT:
                    result = _Value(_CONNECTION)
                self.bind(entry.optional_vars, result, state)
            return self.block(item.body, state)
        elif isinstance(item, (ast.Import, ast.ImportFrom)):
            for alias in item.names:
                self.bind_import(item, alias, state)
        elif isinstance(item, (ast.Return, ast.Raise)):
            for child in ast.iter_child_nodes(item):
                self.value(child, state)
            return False
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            state.pop(item.name, None)
        elif isinstance(item, ast.expr):
            self.value(item, state)
        elif isinstance(item, ast.Expr):
            self.value(item.value, state)
        else:
            # Unsupported control flow may invalidate assignments without proving a new value.
            for child in ast.walk(item):
                if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                    state.pop(child.id, None)
                elif isinstance(child, (ast.Import, ast.ImportFrom)):
                    for alias in child.names:
                        if alias.name == "*":
                            state.clear()
                        state.pop(alias.asname or alias.name.split(".", 1)[0], None)
                elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
                    state.pop(child.name, None)
        return True

    def branch(self, item, state):
        if isinstance(item.test, ast.Constant) and type(item.test.value) is bool:
            return self.block(item.body if item.test.value else item.orelse, state)
        outcomes = []
        for body in (item.body, item.orelse):
            branch = dict(state)
            if self.block(body, branch):
                outcomes.append(branch)
        state.clear()
        if len(outcomes) == 1:
            state.update(outcomes[0])
        if len(outcomes) == 2:
            left, right = outcomes
            state.update({name: _merge(left.get(name, _UNKNOWN), right.get(name, _UNKNOWN))
                          for name in left.keys() | right.keys()})
        return bool(outcomes)

    def bind(self, target, result, state):
        if isinstance(target, ast.Name):
            state[target.id] = result
        elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
            for child in ast.iter_child_nodes(target):
                self.bind(child, _UNKNOWN, state)

    @staticmethod
    def bind_import(node, alias, state):
        if alias.name == "*":
            state.clear()
        elif isinstance(node, ast.Import):
            root = alias.name.split(".", 1)[0]
            state[alias.asname or root] = _Value(alias.name if alias.asname else root)
        else:
            state[alias.asname or alias.name] = _Value(f"{node.module}.{alias.name}") if not node.level else _UNKNOWN

    def value(self, node, state):
        if isinstance(node, ast.Name):
            return state.get(node.id, _UNKNOWN)
        if isinstance(node, ast.Attribute):
            base = self.value(node.value, state)
            if node.attr in _REQUEST_FIELDS.get(base.origin, ()):
                return _HTTP
            return _Value(f"{base.origin}.{node.attr}" if base.origin else "", base.from_http)
        if isinstance(node, ast.Call):
            return self.call(node, state)
        if isinstance(node, ast.Subscript):
            base = self.value(node.value, state)
            self.value(node.slice, state)
            if base.origin == "django.db.connections":
                return _Value(_DJANGO)
            return _HTTP if base.from_http else _UNKNOWN
        if isinstance(node, ast.Await):
            return self.value(node.value, state)
        if isinstance(node, ast.NamedExpr):
            value = self.value(node.value, state)
            self.bind(node.target, value, state)
            return value
        if isinstance(node, ast.IfExp):
            self.value(node.test, state)
            if isinstance(node.test, ast.Constant) and type(node.test.value) is bool:
                return self.value(node.body if node.test.value else node.orelse, state)
            return _merge(self.value(node.body, state), self.value(node.orelse, state))
        if isinstance(node, ast.FormattedValue):
            return _combined([self.value(node.value, state), self.value(node.format_spec, state)])
        if isinstance(node, ast.Dict):
            for key in node.keys:
                self.value(key, state)
            return _combined(self.value(value, state) for value in node.values)
        if isinstance(node, (ast.JoinedStr, ast.BoolOp, ast.List, ast.Tuple, ast.Set)) or (
                isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod))):
            return _combined(self.value(child, state) for child in ast.iter_child_nodes(node))
        if isinstance(node, (ast.BinOp, ast.UnaryOp, ast.Compare)):
            for child in ast.iter_child_nodes(node):
                self.value(child, state)
        return _UNKNOWN

    def call(self, node, state):
        function = self.value(node.func, state)
        args = [self.value(arg, state) for arg in node.args]
        named = {arg.arg: self.value(arg.value, state) for arg in node.keywords}
        name = function.origin
        if name in _SQL_KEYWORDS or name in _SQLITE_SINKS:
            query = args[0] if args else named.get(_SQL_KEYWORDS.get(name, ""), _UNKNOWN)
            if query.from_http and (name not in _TEXT_EXECUTION or query.origin == _SQL_TEXT):
                self.findings.append(Finding(
                    "SRC.PY.HTTP_INPUT_IN_SQL", "high", self.path, node.lineno,
                    "HTTP input may become part of the SQL statement passed to a database API.",
                    "Use a fixed SQL statement and pass data as bound parameters. Use a fixed allowlist for identifiers.",
                ))
        origin = sql_constructor(node, name)
        if origin:
            return _Value(origin)
        if name == f"{_SQLITE}.cursor" and not (node.args or node.keywords):
            return _Value(_SQLITE_CURSOR)
        if name in ("django.db.connection.cursor", f"{_DJANGO}.cursor"):
            return _Value(_DJANGO_CURSOR)
        if name == f"{_ENGINE}.connect":
            return _Value(_CONNECTION)
        if name == f"{_ENGINE}.begin":
            return _Value(_ENGINE_CONTEXT)
        if name in {"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"}:
            query = args[0] if args else named.get("text", _UNKNOWN)
            return _Value(_SQL_TEXT, query.from_http)
        if name == f"{_SQL_TEXT}.bindparams":
            return _Value(_SQL_TEXT, function.from_http)
        if name in _REQUEST_CALLS:
            return _HTTP
        if name == "builtins.str":
            return _combined(args)
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in _TEXT_HELPERS:
                return _combined([function, *args, *named.values()])
            if node.func.attr in {"get", "getlist"}:
                return _combined([function, *args[1:], named.get("default", _UNKNOWN)])
        return _UNKNOWN


def scan_sql_scope(path, body, names, arguments, annotation_names):
    flow = _Flow(path)
    state = {name: _Value(value) for name, value in names.items()}
    if arguments is not None:
        annotations = {name: _Value(value) for name, value in annotation_names.items()}
        for parameter in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
            annotation = flow.value(parameter.annotation, annotations)
            if annotation.origin in _REQUEST_ANNOTATIONS:
                state[parameter.arg] = annotation
    flow.block(body, state)
    return flow.findings
