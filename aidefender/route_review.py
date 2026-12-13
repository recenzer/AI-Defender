"""Find object lookups worth an authorization review in explicit local handlers."""

import ast
from pathlib import PurePosixPath
import re

from .model import Finding


_HTTP = {"get", "post", "put", "patch", "delete", "head", "api_route"}
_FIELDS = re.compile(r"\{([a-zA-Z_]\w*)(?::[^}]+)?\}")
_IDENT = re.compile(r"[a-zA-Z_$][a-zA-Z0-9_$]*\Z")
_PERMISSIONS = re.compile(r"permission|authorize|ownership|owner|require.*role|tenant|access", re.I)


def _qualified(node, imports):
    if isinstance(node, ast.Name):
        return imports.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return _qualified(node.value, imports) + "." + node.attr
    return ""


def _imports(tree):
    names = {}
    for item in tree.body:
        if isinstance(item, ast.Import):
            for entry in item.names:
                base = entry.name.split(".")[0]
                names[entry.asname or base] = entry.name if entry.asname else base
        elif isinstance(item, ast.ImportFrom) and item.level == 0:
            for entry in item.names:
                names[entry.asname or entry.name] = f"{item.module}.{entry.name}"
    return names


def _assigned(tree):
    for item in tree.body:
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            yield item.targets[0].id, item.value
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            yield item.target.id, item.value


def _body(node):
    """Stop at scope boundaries so an uncalled helper does not count as a guard."""
    stack = list(reversed(node.body))
    while stack:
        item = stack.pop()
        yield item
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(item))))


def _lookup_fields(node, value):
    fields = [kw for kw in node.keywords if kw.arg in {"pk", "id"} and isinstance(kw.value, ast.Name)
              and kw.value.id in value]
    # An additional explicit filter may constrain ownership. Leave that form for manual review.
    return bool(fields) and len(fields) == len(node.keywords)


def _finding(framework, path, line):
    return Finding("SRC." + framework + ".OBJECT_AUTHORIZATION_REVIEW", "medium", path, line,
                   "A route parameter selects a record by ID without an explicit owner or role filter at the lookup.",
                   "Review object authorization and scope the lookup to the current user, organization or access policy.")


def _django_links(tree, origin):
    for name, value in _assigned(tree):
        if name != "urlpatterns" or not isinstance(value, (ast.List, ast.Tuple)):
            continue
        for route in value.elts:
            if (isinstance(route, ast.Call) and origin(route.func) == "django.urls.path" and len(route.args) >= 2
                    and isinstance(route.args[0], ast.Constant) and isinstance(route.args[0].value, str)):
                params = re.findall(r"<(?:[a-zA-Z_]\w*:)?([a-zA-Z_]\w*)>", route.args[0].value)
                if params:
                    yield route.args[1], params


def python_route_review(path, tree, external_routes=(), *, django_only=False):
    imports = _imports(tree)
    def origin(node):
        return _qualified(node, imports)
    bindings = dict(_assigned(tree))
    routers = {name for name, value in bindings.items() if isinstance(value, ast.Call) and
               (origin(value.func) in {"fastapi.FastAPI", "fastapi.APIRouter",
                                       "fastapi.applications.FastAPI", "fastapi.routing.APIRouter"})
               and not any(kw.arg == "dependencies" for kw in value.keywords)}
    django_paths = set(external_routes)
    if not django_only:
        for target, params in _django_links(tree, origin):
            if isinstance(target, ast.Name):
                django_paths.update((target.id, value) for value in params)
    findings = []
    for view in tree.body:
        if not isinstance(view, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(_PERMISSIONS.search(origin(deco.func if isinstance(deco, ast.Call) else deco))
               for deco in view.decorator_list):
            continue
        params = (*view.args.posonlyargs, *view.args.args, *view.args.kwonlyargs)
        if any(arg.annotation is not None and _PERMISSIONS.search(ast.unparse(arg.annotation)) for arg in params):
            continue
        if any(isinstance(item, ast.Call) and _PERMISSIONS.search(origin(item.func))
               for item in (*view.args.defaults, *view.args.kw_defaults) if item is not None):
            continue
        django_fields = {param for name, param in django_paths if name == view.name}
        api_fields = set()
        for deco in view.decorator_list:
            if (not django_only and isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                    and isinstance(deco.func.value, ast.Name) and deco.func.value.id in routers and deco.func.attr in _HTTP
                    and deco.args and isinstance(deco.args[0], ast.Constant) and isinstance(deco.args[0].value, str)
                    and not any(kw.arg == "dependencies" for kw in deco.keywords)):
                api_fields.update(_FIELDS.findall(deco.args[0].value))
        sessions = {arg.arg for arg in params if origin(arg.annotation) in
                    {"sqlalchemy.orm.Session", "sqlalchemy.ext.asyncio.AsyncSession",
                     "sqlalchemy.orm.session.Session", "sqlalchemy.ext.asyncio.session.AsyncSession"}}
        if not (django_fields or api_fields):
            continue
        calls = [node for node in _body(view) if isinstance(node, ast.Call)]
        for node in calls:
            function = origin(node.func)
            if django_fields and _lookup_fields(node, django_fields):
                shortcut = function == "django.shortcuts.get_object_or_404" and node.args and isinstance(node.args[0], ast.Name)
                manager = not node.args and function.endswith(".objects.get")
                if shortcut or manager:
                    findings.append(_finding("DJANGO", path, node.lineno))
            if (api_fields and function in {f"{session}.get" for session in sessions} and len(node.args) == 2
                    and not node.keywords and isinstance(node.args[1], ast.Name) and node.args[1].id in api_fields):
                findings.append(_finding("FASTAPI", path, node.lineno))
    return findings


class ProjectRoutes:
    """Resolve explicit Django URLConf imports inside the scanned tree."""

    def __init__(self):
        self.views = {}
        self.routes = {}
        self.remaining = 2 * 1024**2
        self.omitted = False

    def add(self, path, tree, text):
        if ".objects.get" in text or "get_object_or_404" in text:
            if self.remaining >= len(text) and len(self.views) < 128:
                self.views[path] = tree
                self.remaining -= len(text)
            else:
                self.omitted = True
        if "urlpatterns" not in text:
            return
        names = _imports(tree)
        directory = PurePosixPath(path).parent.parts
        for item in tree.body:
            if not isinstance(item, ast.ImportFrom) or not item.level or item.level > len(directory) + 1:
                continue
            package = directory[:len(directory) - item.level + 1]
            for entry in item.names:
                names[entry.asname or entry.name] = ".".join((*package, *((item.module,) if item.module else ()), entry.name))
        for target, fields in _django_links(tree, lambda node: _qualified(node, names)):
            qualified = _qualified(target, names)
            if "." not in qualified or qualified.startswith("."):
                continue
            module, method = qualified.rsplit(".", 1)
            if len(self.routes) >= 256:
                self.omitted = True
                break
            module_path = module.replace(".", "/") + ".py"
            self.routes.setdefault(module_path, set()).update((method, field) for field in fields)

    def findings(self):
        return [finding for path, routes in self.routes.items() if path in self.views
                for finding in python_route_review(path, self.views[path], routes, django_only=True)]


def _close(values, start):
    brackets = {"(": ")", "[": "]", "{": "}"}
    stack = [brackets[values[start]]]
    for index in range(start + 1, len(values)):
        value = values[index]
        if value in brackets:
            stack.append(brackets[value])
        elif value in {"}", "]", ")"}:
            if value != stack.pop():
                return None
            if not stack:
                return index
    return None


def express_route_review(path, tokens):
    values = [value for value, _ in tokens]
    imports = set()
    for index, value in enumerate(values):
        if value not in {"'express'", '"express"'}:
            continue
        if index >= 3 and values[index - 3] == "import" and values[index - 1] == "from":
            imports.add(values[index - 2])
        if index >= 4 and values[index - 3:index] == ["=", "require", "("]:
            imports.add(values[index - 4])
    apps = set()
    for index, value in enumerate(values):
        if value not in imports or index < 3 or values[index - 1] != "=" or values[index - 3] not in {"const", "let"}:
            continue
        if values[index + 1:index + 3] == ["(", ")"] or values[index + 1:index + 5] == [".", "Router", "(", ")"]:
            apps.add(values[index - 2])
    if not apps:
        return []
    findings = []
    route_count = 0
    for index, app in enumerate(values):
        if app not in apps or values[index + 1:index + 2] != ["."] or index + 10 >= len(values):
            continue
        if values[index + 2] not in _HTTP or values[index + 3] != "(" or values[index + 5] != ",":
            continue
        route = values[index + 4]
        if route[:1] not in {"'", '"'}:
            continue
        fields = set(re.findall(r":([a-zA-Z_]\w*)", route[1:-1]))
        start = index + 6
        if not fields:
            continue
        route_count += 1
        if route_count > 256:
            break
        if values[start] == "async":
            start += 1
        if values[start] != "(":
            continue
        close = _close(values, start)
        if close is None or values[close + 1:close + 3] != ["=>", "{"] or not _IDENT.fullmatch(values[start + 1]):
            continue
        request = values[start + 1]
        end = _close(values, close + 2)
        if end is None or end - close > 4096 or values[end + 1:end + 2] != [")"]:
            continue
        body = values[close + 3:end]
        for offset in range(2, len(body)):
            if (body[offset] not in {"findById", "findByIdAndUpdate", "findByIdAndDelete"}
                    or body[offset - 1] != "." or not body[offset - 2][:1].isupper()):
                continue
            args = body[offset + 1:offset + 7]
            if len(args) == 6 and args[:5] == ["(", request, ".", "params", "."] and args[-1] in fields:
                findings.append(_finding("EXPRESS", path, tokens[close + 3 + offset][1]))
    return findings
