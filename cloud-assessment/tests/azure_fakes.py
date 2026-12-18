"""Real Azure management clients answering from canned REST responses, for tests.

``FakeTransport`` is an azure-core transport: the installed SDK builds each
request, sends it here, and deserializes the JSON this returns into its own
models (``TrackedResource``, ``Site``, ``SiteConfigResource`` ...). A check
then reads exactly the attributes a real run gets, so an attribute the
model doesn't have fails the test, which a MagicMock would hide.
"""

from __future__ import annotations

import json
from typing import Any

from azure.core.credentials import AccessToken, AccessTokenInfo
from azure.core.pipeline.transport import HttpTransport
from azure.core.rest._http_response_impl import HttpResponseImpl

SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"


class FakeCredential:
    """A credential that hands out a dummy token (no network)."""

    def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        return AccessToken("token", 9_999_999_999)

    def get_token_info(self, *scopes: str, options: Any = None) -> AccessTokenInfo:
        return AccessTokenInfo("token", 9_999_999_999)


class _Raw:
    def close(self) -> None:
        pass


class FakeTransport(HttpTransport):
    """Answers each request from ``routes``: (URL path suffix, JSON body or HTTP status).

    The first route whose path suffix ends the request's URL path answers it;
    an int answers with that error status. A request no route matches gets a
    404, so a wrong URL fails loudly. ``requests`` lists the paths requested.
    """

    def __init__(self, routes: list[tuple[str, Any]]):
        self.routes = routes
        self.requests: list[str] = []

    def __enter__(self) -> "FakeTransport":
        return self

    def __exit__(self, *args: Any) -> None:
        pass

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    def send(self, request: Any, **kwargs: Any) -> HttpResponseImpl:
        from urllib.parse import urlparse

        path = urlparse(request.url).path
        self.requests.append(path)
        body = next((answer for suffix, answer in self.routes if path.endswith(suffix)), 404)
        if isinstance(body, int):
            status = body
            body = {"error": {"code": "AuthorizationFailed" if status == 403 else "NotFound",
                              "message": f"status {status} for {path}"}}
        else:
            status = 200
        response = HttpResponseImpl(
            request=request, internal_response=_Raw(), status_code=status,
            reason="OK" if status == 200 else "Error", content_type="application/json",
            headers={"Content-Type": "application/json"}, stream_download_generator=None,
        )
        response._content = json.dumps(body).encode()
        response._is_stream_consumed = True
        return response


def client(cls: type, transport: FakeTransport) -> Any:
    """A real management client of ``cls`` whose requests go to ``transport``."""
    return cls(FakeCredential(), SUBSCRIPTION, transport=transport)
