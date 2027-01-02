"""Offline edge-case tests for :mod:`auditless.fastapi_app` (issue #347).

The module only builds the FastAPI app (``build_fastapi``); these tests use
the in-process ``TestClient`` to exercise app construction, the health and
root routes registered on a built app, unknown routes, method-not-allowed
responses and middleware/CORS wiring. Nothing leaves the process: no
sockets, no network, no live host.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from auditless.fastapi_app import build_fastapi

ALLOWED_ORIGIN = "http://allowed.test"


def _build_test_app() -> FastAPI:
    """Return a built app with the representative root and health routes."""
    app = build_fastapi(title="auditless-edge", version="9.9", description="edge")

    @app.get("/")
    def root() -> dict[str, str]:
        return {"service": "auditless-edge"}

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    return app


def test_build_fastapi_returns_configured_app() -> None:
    """build_fastapi forwards constructor kwargs to a real FastAPI app."""
    app = build_fastapi(
        title="Auditless API",
        version="1.0",
        description="local API",
    )
    assert isinstance(app, FastAPI)
    assert app.title == "Auditless API"
    assert app.version == "1.0"
    assert app.description == "local API"
    # Construction registers FastAPI's default docs routes, nothing else.
    paths = {route.path for route in app.routes if hasattr(route, "path")}
    assert {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"} <= paths
    assert not paths & {"/", "/health"}
    assert app.user_middleware == []


def test_root_and_health_routes_respond_ok() -> None:
    """The root and health routes on a built app answer with 200 and JSON."""
    app = _build_test_app()
    with TestClient(app) as client:
        root = client.get("/")
        health = client.get("/health")
    assert root.status_code == 200
    assert root.json() == {"service": "auditless-edge"}
    assert health.status_code == 200
    assert health.json() == {"ok": True}


def test_unknown_route_returns_404() -> None:
    """Any path without a registered route yields a JSON 404 problem body."""
    app = _build_test_app()
    with TestClient(app) as client:
        response = client.get("/definitely-not-registered")
    assert response.status_code == 404
    assert response.json()["detail"] == "Not Found"


def test_method_not_allowed_on_existing_route() -> None:
    """A GET-only route rejects POST/DELETE with 405 and an Allow header."""
    app = _build_test_app()
    with TestClient(app) as client:
        post = client.post("/health", json={})
        delete = client.delete("/")
    for response in (post, delete):
        assert response.status_code == 405
        allow = response.headers.get("allow", "")
        assert "GET" in allow


def test_unknown_route_with_wrong_method_still_404() -> None:
    """Unregistered paths stay 404 even when the method differs from GET."""
    app = _build_test_app()
    with TestClient(app) as client:
        response = client.post("/no-such-route", json={})
    assert response.status_code == 404


def test_http_middleware_runs_on_built_app() -> None:
    """Custom middleware added after build_fastapi executes on requests."""
    app = _build_test_app()
    seen: list[str] = []

    @app.middleware("http")
    async def mark_request(request: Request, call_next):
        seen.append(request.url.path)
        return await call_next(request)

    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert seen == ["/health"]


def test_cors_middleware_preflight_and_simple_request() -> None:
    """CORSMiddleware answers preflight and tags allowed-origin responses."""
    app = build_fastapi(title="auditless-cors")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[ALLOWED_ORIGIN],
        allow_methods=["GET"],
        allow_headers=["X-Test"],
    )

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as client:
        preflight = client.options(
            "/health",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "GET",
            },
        )
        simple = client.get("/health", headers={"Origin": ALLOWED_ORIGIN})
        disallowed = client.get("/health", headers={"Origin": "http://evil.test"})

    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert "GET" in preflight.headers["access-control-allow-methods"]
    assert simple.status_code == 200
    assert simple.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert disallowed.status_code == 200
    assert "access-control-allow-origin" not in disallowed.headers
