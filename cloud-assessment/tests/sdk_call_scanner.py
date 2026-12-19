"""Static scanner behind ``test_sdk_call_signatures.py`` (no network, no mocks).

The check unit tests replace every cloud client with a MagicMock, which accepts
any method and any keyword, so a call the installed SDK would reject goes
unnoticed until a real run swallows the TypeError.  This scanner parses
``ada_cloud_audit/checks/{gcp,azure}/*.py`` and follows each SDK object from
the expression that creates it to the calls made on it, then checks each call
against the installed SDK:

* GCP client libraries (``kms_v1.KeyManagementServiceClient``,
  ``storage.Client`` and so on): the method exists on the class and
  ``inspect.signature`` binds the call's positional count and keyword names.
  Keys of a literal ``request={...}`` dict and keywords of a request-message
  constructor are checked against the message's fields.
* googleapiclient discovery chains (``service.projects()...list(...)``): the
  service is built offline from the static discovery document that ships with
  google-api-python-client (the document a real run uses), and each resource
  method is called with the call's keyword names so the library's own checks
  (unknown keyword, missing required parameter, enum values) run.  The request
  it returns is never executed.
* Azure management clients: built with a dummy credential, as
  ``test_sdk_contracts`` does; ``<client>.<group>.<method>`` resolves through
  the real operation-group object.
* Microsoft Graph: ``GraphServiceClient`` is built with the dummy credential and
  request-builder chains are followed on the real builders, which only compose
  URLs.  Calling an ``async def`` method returns a coroutine; calling a method
  the coroutine doesn't have (``.result()``) is a mismatch.

A call on a value the scanner can't type, but which came from an SDK, is
recorded as unresolved.  Calls on returned data (a dict, list, string or
datetime from an SDK response) are not SDK calls and are only counted.

Reads of paginated listings are recorded in ``paged_reads`` for
``test_paged_reads``: a discovery method whose response in the static
discovery document has a ``nextPageToken`` field reads every page only if the
same function also calls ``<method>_next`` on that resource; a client-library
pager (GAPIC ``*Pager``, Azure ``ItemPaged``, or their ``pages``/``by_page()``)
reads every page when iterated, and only the first when passed to ``next()``.
"""

from __future__ import annotations

import ast
import collections.abc
import copy
import datetime
import importlib
import inspect
import types
import typing
import warnings
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

SDK_PREFIXES = ("google.", "googleapiclient", "azure.", "msgraph", "kiota_")
SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000000"

# Method names of builtin data types.  A call with one of these names on an
# untyped value that came from an SDK is a call on response data, not on the SDK.
DATA_METHODS = frozenset(
    name
    for t in (str, bytes, dict, list, set, tuple, datetime.datetime, datetime.timedelta)
    for name in dir(t)
    if not name.startswith("_")
)

# Iteration element types the SDK doesn't annotate: (module, class, method) -> (module, class).
ELEMENT_TYPES = {
    ("google.cloud.storage", "Client", "list_buckets"): ("google.cloud.storage", "Bucket"),
}

_MISSING = object()
_ARG = object()  # stands in for an argument value when binding a signature


# --- what the scanner knows about an expression -------------------------------------


class _Value:
    """Abstract value of an expression that came from an SDK.  ``None`` means non-SDK."""


@dataclass(eq=False)
class _Mod(_Value):
    obj: types.ModuleType


@dataclass(eq=False)
class _Obj(_Value):
    obj: object  # a real class or function from an SDK


@dataclass(eq=False)
class _Inst(_Value):
    cls: type
    live: object = None  # a real instance built offline, when one is needed
    needs_live: bool = False  # attributes exist only on a built instance, and building it failed
    azure_client: bool = False


@dataclass(eq=False)
class _Disc(_Value):
    live: object  # googleapiclient Resource built from the static discovery document
    label: str


@dataclass(eq=False)
class _Coro(_Value):
    origin: str


@dataclass(eq=False)
class _Seq(_Value):
    elem: _Value | None
    pager: str | None = None  # an SDK pager (or an iterator over one): which class


@dataclass(eq=False)
class _Unknown(_Value):
    why: str
    missing: bool = False  # the SDK object was built and the attribute isn't on it
    parameter: bool = False  # a function parameter: may or may not hold an SDK object


@dataclass(eq=False)
class _Helper(_Value):
    node: ast.FunctionDef


@dataclass(frozen=True)
class CallRecord:
    path: str  # relative to the checks package, e.g. "gcp/iam.py"
    line: int
    key: str  # path::function::call, stable across edits elsewhere in the file
    status: str  # "ok", "mismatch" or "unresolved"
    target: str = ""
    problem: str = ""

    @property
    def provider(self) -> str:
        return self.path.split("/", 1)[0]


@dataclass(frozen=True)
class PagedRead:
    """A read of a paginated listing, and whether it reads every page."""

    path: str
    line: int
    key: str  # path::function::what
    every_page: bool


@dataclass
class ScanResult:
    records: list[CallRecord] = field(default_factory=list)
    paged_reads: list[PagedRead] = field(default_factory=list)
    data_calls: Counter = field(default_factory=Counter)  # provider -> calls on response data
    import_problems: list[str] = field(default_factory=list)
    azure_groups: dict[type, set[str]] = field(default_factory=dict)


# --- helpers --------------------------------------------------------------------------


def _wrap(obj) -> _Value | None:
    if isinstance(obj, types.ModuleType):
        return _Mod(obj)
    if inspect.isclass(obj) or inspect.isroutine(obj):
        return _Obj(obj)
    if obj is None or isinstance(obj, (str, bytes, int, float, bool, list, dict, tuple, set)):
        return None
    return _Inst(type(obj), live=obj)


def _type_hints(obj) -> dict:
    try:
        return typing.get_type_hints(inspect.unwrap(obj))
    except Exception:
        return {}


def _from_hint(hint) -> _Value | None:
    """A value for a type hint: a class, Optional[class] or Iterator-like[class]."""
    if inspect.isclass(hint) and hint.__module__.startswith(SDK_PREFIXES):
        return _Inst(hint)
    args = [a for a in typing.get_args(hint) if a is not type(None)]
    origin = typing.get_origin(hint)
    if origin in (typing.Union, types.UnionType) and len(args) == 1:
        return _from_hint(args[0])
    if (origin is not None and len(args) == 1 and inspect.isclass(origin)
            and issubclass(origin, collections.abc.Iterable) and inspect.isclass(args[0])):
        pager = origin.__name__ if origin.__name__ == "ItemPaged" else None  # azure.core.paging
        return _Seq(_Inst(args[0]), pager=pager)
    return None


def _pager(value) -> str | None:
    """The pager class name if ``value`` is an SDK pager (or an iterator over one), else None."""
    if isinstance(value, _Seq):
        return value.pager
    if (isinstance(value, _Inst) and value.cls.__name__.endswith("Pager")
            and ".pagers" in value.cls.__module__):  # GAPIC client-library pager
        return value.cls.__name__
    return None


def _discovery_pages(label: str, method: str) -> bool:
    """True if the method's response in the static discovery document has a nextPageToken field.

    ``label`` is ``"<api> <version>.<resource>.<resource>..."`` as the scanner builds it.
    """
    import json

    from googleapiclient.discovery_cache import get_static_doc

    api, rest = label.split(" ", 1)
    version, *path = rest.split(".")
    doc = json.loads(get_static_doc(api, version))
    node = doc
    for name in path:
        node = node["resources"][name]
    ref = node["methods"][method].get("response", {}).get("$ref")
    return bool(ref) and "nextPageToken" in doc["schemas"][ref].get("properties", {})


def _message_fields(cls) -> set[str] | None:
    """Field names of a proto-plus or protobuf message class, else None."""
    meta = getattr(cls, "meta", None)
    if meta is not None and isinstance(getattr(meta, "fields", None), dict):
        return set(meta.fields)
    descriptor = getattr(cls, "DESCRIPTOR", None)
    if descriptor is not None and hasattr(descriptor, "fields_by_name"):
        return set(descriptor.fields_by_name)
    return None


def _literal(node):
    try:
        return ast.literal_eval(node)
    except Exception:
        return _MISSING


def _dotted(node) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return None


class _ShortenCalls(ast.NodeTransformer):
    def visit_Call(self, node):
        self.generic_visit(node)
        if node.args or node.keywords:
            node.args, node.keywords = [ast.Constant(...)], []
        return node


def _call_text(node: ast.Call) -> str:
    func = _ShortenCalls().visit(copy.deepcopy(node.func))
    return ast.unparse(func) + ("(...)" if node.args or node.keywords else "()")


# --- the scanner ----------------------------------------------------------------------


class Scanner:
    def __init__(self, credential_factory):
        self._credential = credential_factory
        self._live_cache: dict[type, object] = {}
        self.result = ScanResult()
        self.element_types = {}
        for (mod, cls, meth), (emod, ecls) in ELEMENT_TYPES.items():
            try:
                owner = getattr(importlib.import_module(mod), cls)
                self.element_types[(owner, meth)] = getattr(importlib.import_module(emod), ecls)
            except (ImportError, AttributeError):
                pass
        try:
            from kiota_abstractions.base_request_builder import BaseRequestBuilder
        except ImportError:  # pragma: no cover - msgraph extra not installed
            BaseRequestBuilder = ()
        self.request_builder = BaseRequestBuilder

    def scan_source(self, source: str, path: str) -> None:
        with warnings.catch_warnings():  # msgraph warns about its own deprecated classes on import
            warnings.simplefilter("ignore", DeprecationWarning)
            _ModuleScan(self, ast.parse(source), path).run()

    def live_instance(self, cls):
        """A real instance built offline, for classes whose attributes only exist on one."""
        try:
            params = inspect.signature(cls).parameters
        except (TypeError, ValueError):
            params = {}
        if cls.__module__.startswith("azure.mgmt.") and {"credential", "subscription_id"} <= set(params):
            args = (self._credential(), SUBSCRIPTION_ID)
        elif cls.__module__.startswith("msgraph.") and cls.__name__ == "GraphServiceClient":
            args = (self._credential(),)
        else:
            return _MISSING
        if cls not in self._live_cache:
            try:
                self._live_cache[cls] = cls(*args)
            except Exception:
                self._live_cache[cls] = None
        return self._live_cache[cls]


class _ModuleScan:
    def __init__(self, scanner: Scanner, tree: ast.Module, path: str):
        self.s = scanner
        self.tree = tree
        self.path = path
        self.provider = path.split("/", 1)[0]
        self.recording = True
        self.qualname: list[str] = []
        self.visited: set[int] = set()
        self.occurrences: Counter = Counter()
        self.summaries: dict[ast.FunctionDef, _Value | None] = {}
        self.returns: list[_Value | None] = []
        self.module_env: dict = {}
        self.discovery_reads: list[tuple[str, ast.Call, str]] = []  # (function, node, resource.method)
        self.discovery_next: set[tuple[str, str]] = set()  # (function, resource.method)

    # --- driver ---------------------------------------------------------------------

    def run(self):
        functions = []
        for st in self.tree.body:  # module level first, so functions see every module name
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.module_env[st.name] = _Helper(st)
                functions.append(st)
                for expr in [*st.decorator_list, *st.args.defaults, *st.args.kw_defaults]:
                    self.ev(expr, self.module_env)
            else:
                self.stmt(st, self.module_env)
        for fn in functions:
            self.function(fn, self.module_env)
        calls = {id(n): n.lineno for n in ast.walk(self.tree) if isinstance(n, ast.Call)}
        missed = sorted(line for node_id, line in calls.items() if node_id not in self.visited)
        assert not missed, f"scanner did not visit calls in {self.path} at lines {missed}"
        for func, node, method in self.discovery_reads:
            self.paged_read(node, func, _call_text(node), (func, method) in self.discovery_next)

    def function(self, fn, outer_env):
        env = dict(outer_env)
        args = fn.args
        for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if a is not None:
                # The session is a dataclass of ours.  Any other parameter may carry an SDK
                # object in from the caller, so calls on it are recorded unless data methods.
                env[a.arg] = None if a.arg == "session" else _Unknown(
                    f"parameter {a.arg} of {fn.name}()", parameter=True)
        self.qualname.append(fn.name)
        try:
            self.walk(fn.body, env)
        finally:
            self.qualname.pop()

    def summary(self, helper: _Helper):
        """What a module-level helper returns, worked out without recording its calls."""
        node = helper.node
        if node in self.summaries:
            return self.summaries[node]
        self.summaries[node] = None  # recursion guard
        saved = (self.recording, self.returns)
        self.recording, self.returns = False, []
        try:
            self.function(node, self.module_env)
            found = [v for v in self.returns if v is not None]
        finally:
            self.recording, self.returns = saved
        self.summaries[node] = found[0] if found else None
        return self.summaries[node]

    # --- recording --------------------------------------------------------------------

    def record(self, node: ast.Call, status: str, target: str = "", problem: str = ""):
        if not self.recording:
            return
        func = ".".join(self.qualname) or "<module>"
        text = _call_text(node)
        base = f"{self.path}::{func}::{text}"
        self.occurrences[base] += 1
        key = base if self.occurrences[base] == 1 else f"{base}#{self.occurrences[base]}"
        self.s.result.records.append(
            CallRecord(self.path, node.lineno, key, status, target, problem))

    def paged_read(self, node, func: str, what: str, every_page: bool):
        self.s.result.paged_reads.append(
            PagedRead(self.path, node.lineno, f"{self.path}::{func}::{what}", every_page))

    def function_name(self) -> str:
        return ".".join(self.qualname) or "<module>"

    # --- statements -------------------------------------------------------------------

    def walk(self, body, env):
        for st in body:
            self.stmt(st, env)

    def stmt(self, st, env):
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            self.bind_import(st, env)
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for expr in [*st.decorator_list, *st.args.defaults, *st.args.kw_defaults]:
                self.ev(expr, env)
            env[st.name] = None
            self.function(st, env)
        elif isinstance(st, ast.Return):
            self.returns.append(self.ev(st.value, env))
        elif isinstance(st, ast.Assign):
            value = self.ev(st.value, env)
            for target in st.targets:
                self.bind(target, value, env)
        elif isinstance(st, (ast.AnnAssign, ast.AugAssign)):
            value = self.ev(st.value, env)
            if isinstance(st, ast.AnnAssign):
                self.bind(st.target, value, env)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self.bind(st.target, self.elem(self.ev(st.iter, env)), env)
            self.walk(st.body, env)
            self.walk(st.orelse, env)
        elif isinstance(st, (ast.While, ast.If)):
            self.ev(st.test, env)
            self.walk(st.body, env)
            self.walk(st.orelse, env)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                value = self.ev(item.context_expr, env)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, value, env)
            self.walk(st.body, env)
        elif isinstance(st, (ast.Try, ast.TryStar)):
            self.walk(st.body, env)
            for handler in st.handlers:
                self.ev(handler.type, env)
                if handler.name:
                    env[handler.name] = None
                self.walk(handler.body, env)
            self.walk(st.orelse, env)
            self.walk(st.finalbody, env)
        else:  # Expr, Raise, Assert, Delete, Match, ...: visit every expression and block
            for child in ast.iter_child_nodes(st):
                if isinstance(child, ast.expr):
                    self.ev(child, env)
                elif isinstance(child, ast.stmt):
                    self.stmt(child, env)
                else:
                    for sub in ast.iter_child_nodes(child):
                        if isinstance(sub, ast.expr):
                            self.ev(sub, env)
                        elif isinstance(sub, ast.stmt):
                            self.stmt(sub, env)

    def bind_import(self, st, env):
        if isinstance(st, ast.Import):
            for alias in st.names:
                if alias.name.startswith(SDK_PREFIXES):
                    name = alias.asname or alias.name.split(".")[0]
                    target = alias.name if alias.asname else name
                    env[name] = self.import_module(target, alias.name)
                else:
                    env[alias.asname or alias.name.split(".")[0]] = None
            return
        module = st.module or ""
        for alias in st.names:
            name = alias.asname or alias.name
            if st.level or not module.startswith(SDK_PREFIXES):
                env[name] = None
                continue
            mod = self.import_module(module, module)
            if not isinstance(mod, _Mod):
                env[name] = mod
                continue
            obj = getattr(mod.obj, alias.name, _MISSING)
            if obj is _MISSING:
                sub = self.import_module(f"{module}.{alias.name}", f"{module}.{alias.name}", quiet=True)
                if isinstance(sub, _Mod):
                    obj = sub.obj
            if obj is _MISSING:
                if self.recording:
                    self.s.result.import_problems.append(
                        f"{self.path}:{st.lineno}: cannot import name {alias.name!r} from {module}")
                env[name] = _Unknown(f"{module}.{alias.name} does not exist")
            else:
                env[name] = _wrap(obj)

    def import_module(self, name, shown, quiet=False):
        try:
            return _Mod(importlib.import_module(name))
        except ImportError as e:
            if self.recording and not quiet:
                self.s.result.import_problems.append(f"{self.path}: cannot import {shown}: {e}")
            return _Unknown(f"cannot import {shown}")

    def bind(self, target, value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
            for key in [k for k in env if k.startswith(target.id + ".")]:
                del env[key]
        elif isinstance(target, ast.Attribute):
            self.ev(target.value, env)
            dotted = _dotted(target)
            if dotted:
                env[dotted] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            part = value if isinstance(value, _Unknown) else None
            for elt in target.elts:
                self.bind(elt, part, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, None, env)
        else:
            self.ev(target, env)

    # --- expressions ------------------------------------------------------------------

    def ev(self, node, env):
        if node is None:
            return None
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            dotted = _dotted(node)
            if dotted and dotted in env:
                return env[dotted]
            return self.attribute(self.ev(node.value, env), node.attr)
        if isinstance(node, ast.Subscript):
            value = self.ev(node.value, env)
            self.ev(node.slice, env)
            if isinstance(value, _Seq):
                return value.elem
            return value if isinstance(value, _Unknown) else None
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in node.generators:
                self.bind(gen.target, self.elem(self.ev(gen.iter, inner)), inner)
                for cond in gen.ifs:
                    self.ev(cond, inner)
            if isinstance(node, ast.DictComp):
                self.ev(node.key, inner)
                self.ev(node.value, inner)
                return None
            elem = self.ev(node.elt, inner)
            return _Seq(elem) if elem is not None else None
        if isinstance(node, ast.Lambda):
            inner = dict(env)
            for a in node.args.args:
                inner[a.arg] = None
            self.ev(node.body, inner)
            return None
        if isinstance(node, ast.IfExp):
            self.ev(node.test, env)
            body, orelse = self.ev(node.body, env), self.ev(node.orelse, env)
            return body if body is not None else orelse
        if isinstance(node, ast.BoolOp):
            values = [self.ev(v, env) for v in node.values]
            return next((v for v in values if v is not None), None)
        if isinstance(node, ast.NamedExpr):
            value = self.ev(node.value, env)
            self.bind(node.target, value, env)
            return value
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.ev(child, env)
        return None

    def elem(self, value):
        """What iterating over ``value`` yields."""
        if isinstance(value, _Seq):
            return value.elem
        if isinstance(value, _Inst):
            hinted = _from_hint(_type_hints(getattr(value.cls, "__iter__", None)).get("return"))
            if isinstance(hinted, _Seq):
                return hinted.elem
            return _Unknown(f"elements of {value.cls.__qualname__}")
        if isinstance(value, (_Unknown, _Coro, _Disc)):
            return _Unknown("elements of an SDK value")
        return None

    def attribute(self, value, attr):
        if attr == "pages" and _pager(value):
            return _Seq(_Unknown("a page of results"), pager=_pager(value))
        if value is None or isinstance(value, (_Seq, _Helper)):
            return None
        if isinstance(value, _Mod):
            obj = getattr(value.obj, attr, _MISSING)
            if obj is _MISSING:
                sub = self.import_module(f"{value.obj.__name__}.{attr}", "", quiet=True)
                return sub if isinstance(sub, _Mod) else _Unknown(f"{value.obj.__name__}.{attr}")
            return _wrap(obj)
        if isinstance(value, _Obj):
            obj = getattr(value.obj, attr, _MISSING) if inspect.isclass(value.obj) else _MISSING
            return _Unknown(f"attribute {attr}") if obj is _MISSING else _wrap(obj)
        if isinstance(value, _Inst):
            return self.instance_attribute(value, attr)
        return _Unknown(f"attribute {attr} of an untyped SDK value")

    def instance_attribute(self, value: _Inst, attr):
        name = value.cls.__qualname__
        if value.live is not None:
            if value.azure_client:
                self.s.result.azure_groups.setdefault(value.cls, set()).add(attr)
            try:
                found = getattr(value.live, attr)
            except AttributeError:
                return _Unknown(f"{name} has no attribute {attr!r}", missing=True)
            except Exception:
                return _Unknown(f"{name}.{attr} could not be read offline")
            return _wrap(found)
        if value.needs_live:
            return _Unknown(f"{name} could not be built offline")
        fields = _message_fields(value.cls)
        if fields is not None and attr in fields:  # proto-plus converts some (Duration -> timedelta)
            return _Unknown(f"field {name}.{attr}")
        raw = inspect.getattr_static(value.cls, attr, _MISSING)
        if isinstance(raw, property):
            return _from_hint(_type_hints(raw.fget).get("return")) or _Unknown(f"{name}.{attr}")
        if raw is _MISSING:
            hint = _type_hints(value.cls).get(attr) if inspect.isclass(value.cls) else None
            return _from_hint(hint) or _Unknown(f"{name}.{attr}")
        if inspect.isroutine(raw) or isinstance(raw, (staticmethod, classmethod)):
            return _Unknown(f"{name}.{attr} referenced, not called")
        if hasattr(type(raw), "__get__"):  # a field descriptor: the value's type isn't known statically
            return _Unknown(f"{name}.{attr}")
        return _wrap(raw) or _Unknown(f"{name}.{attr}")

    # --- calls ------------------------------------------------------------------------

    def call(self, node: ast.Call, env):
        if self.recording:
            self.visited.add(id(node))
        func = node.func
        receiver = self.ev(func.value, env) if isinstance(func, ast.Attribute) else None
        callee = None if isinstance(func, ast.Attribute) else self.ev(func, env)
        args = [self.ev(a, env) for a in node.args]
        for kw in node.keywords:
            self.ev(kw.value, env)
        if isinstance(func, ast.Attribute):
            return self.method_call(node, receiver, func.attr)
        if isinstance(func, ast.Name) and callee is None:
            if func.id == "next" and args and _pager(args[0]):
                if self.recording:
                    self.paged_read(node, self.function_name(), f"next({_pager(args[0])})", False)
                return self.elem(args[0])
            if func.id == "iter" and args and _pager(args[0]):
                return _Seq(self.elem(args[0]), pager=_pager(args[0]))
            if func.id in ("list", "sorted", "tuple", "iter", "reversed") and args and args[0] is not None:
                return _Seq(self.elem(args[0]))
            if func.id == "getattr" and len(args) >= 2 and isinstance(_literal(node.args[1]), str):
                return self.attribute(args[0], _literal(node.args[1]))
            return None
        if isinstance(callee, _Helper):
            return self.summary(callee)
        if isinstance(callee, _Obj):
            return self.invoke(node, callee.obj, getattr(callee.obj, "__qualname__", str(callee.obj)))
        if isinstance(callee, _Unknown) and callee.parameter:
            return None  # a callback passed in by the caller; its body is scanned where it's defined
        if isinstance(callee, _Unknown):
            self.record(node, "unresolved", problem=f"callee is untyped: {callee.why}")
            return _Unknown("result of an untyped call")
        if callee is not None:
            self.record(node, "unresolved", problem=f"calls a {type(callee).__name__.strip('_')} value")
            return _Unknown("result of an untyped call")
        return None

    def method_call(self, node, receiver, attr):
        if attr == "by_page" and isinstance(receiver, _Seq) and receiver.pager:
            return _Seq(_Unknown("a page of results"), pager=receiver.pager)
        if receiver is None or isinstance(receiver, (_Seq, _Helper)):
            return None
        if isinstance(receiver, _Unknown):
            if receiver.missing:
                self.record(node, "mismatch", problem=receiver.why)
                return _Unknown(f"result of .{attr}()")
            if attr in DATA_METHODS:
                if self.recording:
                    self.s.result.data_calls[self.provider] += 1
                return _Unknown("response data")
            self.record(node, "unresolved", problem=f"receiver is untyped: {receiver.why}")
            return _Unknown(f"result of .{attr}()")
        if isinstance(receiver, _Coro):
            if hasattr(types.CoroutineType, attr):
                self.record(node, "ok", f"coroutine.{attr}")
            else:
                self.record(node, "mismatch", f"coroutine.{attr}",
                            f"{receiver.origin} is async: called without await it returns a "
                            f"coroutine, and a coroutine has no {attr}() method")
            return _Unknown(f"result of coroutine.{attr}()")
        if isinstance(receiver, _Disc):
            return self.discovery_call(node, receiver, attr)
        if isinstance(receiver, _Mod):
            obj = getattr(receiver.obj, attr, _MISSING)
            label = f"{receiver.obj.__name__}.{attr}"
            if obj is _MISSING:
                self.record(node, "mismatch", label, f"module {receiver.obj.__name__} has no {attr}")
                return _Unknown(label)
            return self.invoke(node, obj, label)
        if isinstance(receiver, _Obj):
            owner = receiver.obj
            label = f"{getattr(owner, '__qualname__', owner)}.{attr}"
            if not inspect.isclass(owner):
                self.record(node, "unresolved", label, "calls an attribute of a function")
                return _Unknown(label)
            obj = getattr(owner, attr, _MISSING)
            if obj is _MISSING:
                self.record(node, "mismatch", label, f"{label} does not exist")
                return _Unknown(label)
            return self.invoke(node, obj, label)
        return self.instance_call(node, receiver, attr)

    def instance_call(self, node, value: _Inst, attr):
        label = f"{value.cls.__module__}.{value.cls.__qualname__}.{attr}"
        short = f"{value.cls.__qualname__}.{attr}"
        if value.live is not None:
            try:
                method = getattr(value.live, attr)
            except AttributeError:
                self.record(node, "mismatch", label, f"{value.cls.__qualname__} has no attribute {attr!r}")
                return _Unknown(label)
            return self.invoke(node, method, short, owner=value)
        if value.needs_live:
            self.record(node, "unresolved", label, f"{value.cls.__qualname__} could not be built offline")
            return _Unknown(label)
        raw = inspect.getattr_static(value.cls, attr, _MISSING)
        if raw is _MISSING:
            if hasattr(value.cls, "__getattr__"):
                self.record(node, "unresolved", label, "attributes are resolved at run time")
                return _Unknown(label)
            self.record(node, "mismatch", label, f"{value.cls.__qualname__} has no attribute {attr!r}")
            return _Unknown(label)
        if isinstance(raw, (staticmethod, classmethod)):
            return self.invoke(node, getattr(value.cls, attr), short, owner=value)
        if inspect.isfunction(raw) or inspect.ismethoddescriptor(raw):
            return self.invoke(node, raw, short, owner=value, add_self=True)
        self.record(node, "unresolved", label, f"{short} is not a method")
        return _Unknown(label)

    def invoke(self, node, target, label, owner: _Inst | None = None, add_self=False):
        if inspect.isclass(target):
            return self.construct(node, target, label)
        problem, checked = self.bind_call(node, target, label, add_self)
        if not checked:
            self.record(node, "unresolved", label, "no signature available")
            return _Unknown(label)
        if problem is None:
            problem = self.check_gapic_request(node, target, label)
        self.record(node, "mismatch" if problem else "ok", label, problem or "")
        if inspect.iscoroutinefunction(target) or inspect.iscoroutinefunction(inspect.unwrap(target)):
            return _Coro(label)
        if problem is None and getattr(target, "__module__", "") == "googleapiclient.discovery" \
                and getattr(target, "__name__", "") == "build":
            return self.build_discovery(node)
        if problem is None and owner is not None and isinstance(owner.live, self.s.request_builder):
            args = [v if (v := _literal(a)) is not _MISSING else "placeholder" for a in node.args]
            try:  # request builders only compose URLs
                return _wrap(target(*args)) or _Unknown(label)
            except Exception as e:
                return _Unknown(f"{label} failed offline: {e}")
        if owner is not None:
            element = self.s.element_types.get((owner.cls, getattr(target, "__name__", "")))
            if element is not None:
                return _Seq(_Inst(element))
        return _from_hint(_type_hints(target).get("return")) or _Unknown(f"result of {label}")

    def bind_call(self, node, target, label, add_self):
        try:
            sig = inspect.signature(target)
        except (TypeError, ValueError):
            return None, False
        starred = any(isinstance(a, ast.Starred) for a in node.args)
        double = any(kw.arg is None for kw in node.keywords)
        args = [_ARG] * (len(node.args) - sum(isinstance(a, ast.Starred) for a in node.args))
        if add_self:
            args.insert(0, _ARG)
        kwargs = {kw.arg: _ARG for kw in node.keywords if kw.arg}
        try:
            (sig.bind_partial if starred or double else sig.bind)(*args, **kwargs)
        except TypeError as e:
            return f"{label}: {e}", True
        return None, True

    def check_gapic_request(self, node, target, label):
        """GAPIC methods reject a request together with flattened fields (ValueError), and
        a literal request dict may hold only fields of the request message."""
        params = [p for p in inspect.signature(target).parameters if p != "self"]
        if "request" not in params or not {"retry", "timeout", "metadata"} <= set(params):
            return None
        request = next((kw.value for kw in node.keywords if kw.arg == "request"), None)
        if request is None and node.args and params[0] == "request":
            request = node.args[0]
        flattened = [kw.arg for kw in node.keywords
                     if kw.arg not in (None, "request", "retry", "timeout", "metadata")]
        if request is not None and flattened:
            return f"{label}: a request can't be combined with flattened fields {flattened}"
        if not isinstance(request, ast.Dict):
            return None
        hint = _type_hints(target).get("request")
        messages = [c for c in (typing.get_args(hint) or (hint,)) if _message_fields(c) is not None]
        if not messages:
            return None
        fields = set().union(*(_message_fields(c) for c in messages))
        keys = [_literal(k) for k in request.keys if k is not None]
        unknown = [k for k in keys if isinstance(k, str) and k not in fields]
        if unknown:
            names = ", ".join(c.__name__ for c in messages)
            return f"{label}: request keys {unknown} are not fields of {names}"
        return None

    def construct(self, node, cls, label):
        fields = _message_fields(cls)
        if fields is not None:  # proto-plus / protobuf message
            unknown = [kw.arg for kw in node.keywords
                       if kw.arg and kw.arg not in fields | {"mapping", "ignore_unknown_fields"}]
            limit = 1 if hasattr(cls, "meta") else 0
            problem = None
            if unknown:
                problem = f"{label}: {unknown} are not fields of the message"
            elif len(node.args) > limit:
                problem = f"{label}: takes at most {limit} positional argument(s)"
            self.record(node, "mismatch" if problem else "ok", label, problem or "")
            return _Inst(cls)
        problem, checked = self.bind_call(node, cls, label, add_self=False)
        if not checked:
            self.record(node, "unresolved", label, "no signature available")
            return _Inst(cls)
        self.record(node, "mismatch" if problem else "ok", label, problem or "")
        live = self.s.live_instance(cls)
        if live is _MISSING:
            return _Inst(cls)
        return _Inst(cls, live=live, needs_live=live is None,
                     azure_client=cls.__module__.startswith("azure.mgmt."))

    def build_discovery(self, node):
        api, version = (_literal(a) for a in (node.args + [None, None])[:2])
        if not (isinstance(api, str) and isinstance(version, str)):
            return _Unknown("discovery.build with a non-literal API name")
        from googleapiclient import discovery
        from googleapiclient.http import HttpMock

        try:
            service = discovery.build(api, version, http=HttpMock(), static_discovery=True)
        except Exception as e:
            return _Unknown(f"no static discovery document for {api} {version}: {e}")
        return _Disc(service, f"{api} {version}")

    def discovery_call(self, node, value: _Disc, attr):
        label = f"googleapiclient {value.label}: {attr}"
        method = getattr(value.live, attr, _MISSING)
        if method is _MISSING:
            self.record(node, "mismatch", label,
                        f"the {value.label} discovery document has no resource or method {attr!r} here")
            return _Unknown(label)
        if attr.endswith("_next") and self.recording:
            self.discovery_next.add((self.function_name(), f"{value.label}.{attr[:-5]}"))
        params = list(inspect.signature(method).parameters.values())
        if params and all(p.kind is p.VAR_KEYWORD for p in params):  # an API method
            if self.recording and _discovery_pages(value.label, attr):
                self.discovery_reads.append((self.function_name(), node, f"{value.label}.{attr}"))
            return self.discovery_method(node, method, label)
        problem, _ = self.bind_call(node, method, label, add_self=False)
        self.record(node, "mismatch" if problem else "ok", label, problem or "")
        if problem is None and not params:  # a resource accessor: build the child resource
            return _Disc(method(), f"{value.label}.{attr}")
        return _Unknown(f"result of {label}")

    def discovery_method(self, node, method, label):
        """Call the generated method so googleapiclient runs its own parameter checks."""
        from googleapiclient.http import HttpRequest

        if node.args:
            self.record(node, "mismatch", label, f"{label}: takes keyword arguments only")
            return _Inst(HttpRequest)
        if any(kw.arg is None for kw in node.keywords):
            self.record(node, "unresolved", label, "**kwargs at the call site")
            return _Inst(HttpRequest)
        # An empty list satisfies the library's pattern check for values only known at run time.
        kwargs = {kw.arg: v if (v := _literal(kw.value)) is not _MISSING else []
                  for kw in node.keywords}
        problem = None
        try:
            method(**kwargs)  # returns an HttpRequest; nothing is executed
        except TypeError as e:
            placeholder = 'value "[]"' in str(e)
            problem = None if placeholder else f"{label}: {e}"
        except Exception as e:
            self.record(node, "unresolved", label, f"could not build the request offline: {e}")
            return _Inst(HttpRequest)
        self.record(node, "mismatch" if problem else "ok", label, problem or "")
        return _Inst(HttpRequest)


def scan_checks(credential_factory, providers=("gcp", "azure")) -> ScanResult:
    """Scan the GCP and Azure check modules of the installed package."""
    from ada_cloud_audit import checks

    root = Path(checks.__file__).parent
    scanner = Scanner(credential_factory)
    for provider in providers:
        for path in sorted((root / provider).glob("*.py")):
            scanner.scan_source(path.read_text(encoding="utf-8"), f"{provider}/{path.name}")
    return scanner.result
