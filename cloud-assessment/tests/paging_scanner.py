"""Static scanner behind ``test_paged_reads.py``: boto3 reads that may stop at the first page.

A list operation that AWS paginates returns only its first page to a plain
client call; the rest come back only through a paginator (or a NextToken or
Marker loop).  A check that reads one page and judges the account on it can
pass with a failing resource on page two.  This scanner parses
``ada_cloud_audit/checks/aws/*.py`` and ``checks/base.py``, follows each
``session.client("<service>")`` to the calls made on it, and asks the installed
botocore whether each operation is paginated (``client.can_paginate``).  The
inventory is botocore's own paginator model, so a new paginated operation is
covered without editing this file.

The GCP side (discovery methods whose response has a ``nextPageToken`` field,
and client-library pagers read one item at a time) is recorded by
``sdk_call_scanner``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

_FAKE_CREDENTIALS = {
    "region_name": "us-east-1",
    "aws_access_key_id": "testing",
    "aws_secret_access_key": "testing",
}


@dataclass(frozen=True)
class AwsCall:
    path: str  # relative to the checks package, e.g. "aws/iam.py"
    line: int
    function: str  # qualified name of the enclosing function
    service: str  # botocore service name, e.g. "iam"
    operation: str  # client method, e.g. "list_server_certificates"
    via_paginator: bool  # the operation is read through get_paginator(...)
    paginated: bool  # botocore has a paginator for the operation

    @property
    def key(self) -> str:
        return f"{self.path}::{self.function}::{self.service}.{self.operation}"


@dataclass
class AwsScan:
    calls: list[AwsCall] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # calls the scanner could not resolve

    def unpaged(self) -> list[AwsCall]:
        """Calls of paginated operations made without a paginator."""
        return [c for c in self.calls if c.paginated and not c.via_paginator]


class _Clients:
    """botocore clients built offline, one per service, for ``can_paginate``."""

    def __init__(self):
        import boto3

        self._session = boto3.session.Session(**_FAKE_CREDENTIALS)
        self._clients: dict[str, object] = {}

    def get(self, service: str):
        if service not in self._clients:
            self._clients[service] = self._session.client(service)
        return self._clients[service]


def _client_service(node: ast.AST) -> str | None:
    """``"iam"`` for ``<anything>.client("iam", ...)``, else None."""
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "client" and node.args
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
        return node.args[0].value
    return None


class _ModuleScan(ast.NodeVisitor):
    def __init__(self, scan: AwsScan, clients: _Clients, tree: ast.Module, path: str):
        self.scan = scan
        self.clients = clients
        self.tree = tree
        self.path = path
        self.scopes: list[dict[str, str]] = [{}]
        self.qualname: list[str] = []
        # Every name bound to a client anywhere in the module, for helpers that take a
        # client as a parameter (``_exposed_security_groups(ec2, ...)``).
        self.module_names: dict[str, set[str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                service = _client_service(node.value)
                for target in node.targets:
                    if service and isinstance(target, ast.Name):
                        self.module_names.setdefault(target.id, set()).add(service)

    def run(self):
        self.visit(self.tree)

    def service_of(self, expr: ast.AST) -> str | None:
        direct = _client_service(expr)
        if direct:
            return direct
        if isinstance(expr, ast.Name):
            for scope in reversed(self.scopes):
                if expr.id in scope:
                    return scope[expr.id]
            found = self.module_names.get(expr.id, set())
            if len(found) > 1:
                self.scan.problems.append(
                    f"{self.path}:{expr.lineno}: {expr.id} names clients of several services {sorted(found)}")
            return next(iter(found)) if len(found) == 1 else None
        if isinstance(expr, ast.IfExp):
            sides = {self.service_of(expr.body), self.service_of(expr.orelse)} - {None}
            return sides.pop() if len(sides) == 1 else None
        return None

    def visit_FunctionDef(self, node):
        self.qualname.append(node.name)
        self.scopes.append({})
        try:
            self.generic_visit(node)
        finally:
            self.scopes.pop()
            self.qualname.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        self.generic_visit(node)
        service = self.service_of(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name) and service:
                self.scopes[-1][target.id] = service

    def visit_Call(self, node):
        if isinstance(node.func, ast.Attribute):
            self.call(node)
        self.generic_visit(node)

    def call(self, node: ast.Call):
        service = self.service_of(node.func.value)
        if service is None:
            return
        method = node.func.attr
        function = ".".join(self.qualname) or "<module>"
        client = self.clients.get(service)
        if method == "get_paginator":
            operation = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None
            if not isinstance(operation, str) or not client.can_paginate(operation):
                self.scan.problems.append(
                    f"{self.path}:{node.lineno}: {service}.get_paginator({operation!r}) has no paginator")
                return
            self.scan.calls.append(AwsCall(self.path, node.lineno, function, service, operation, True, True))
            return
        if method in ("can_paginate", "get_waiter", "close"):
            return
        if not callable(getattr(client, method, None)):
            self.scan.problems.append(f"{self.path}:{node.lineno}: {service} client has no method {method!r}")
            return
        self.scan.calls.append(AwsCall(self.path, node.lineno, function, service, method, False,
                                       client.can_paginate(method)))


def scan_source(source: str, path: str, scan: AwsScan | None = None, clients: _Clients | None = None) -> AwsScan:
    scan = scan if scan is not None else AwsScan()
    _ModuleScan(scan, clients or _Clients(), ast.parse(source), path).run()
    return scan


def scan_aws_checks() -> AwsScan:
    """Scan the AWS check modules and the shared helpers in ``checks/base.py``."""
    from ada_cloud_audit import checks

    root = Path(checks.__file__).parent
    scan = AwsScan()
    clients = _Clients()
    for path in [*sorted((root / "aws").glob("*.py")), root / "base.py"]:
        scan_source(path.read_text(encoding="utf-8"), str(path.relative_to(root)), scan, clients)
    return scan
