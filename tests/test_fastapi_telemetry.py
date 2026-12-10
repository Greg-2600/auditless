"""Offline guard for the FastAPI / OpenTelemetry get_logger crash.

A newer FastAPI enables native telemetry and calls
``get_logger(name, version, provider)`` positionally. OpenTelemetry builds
that accept only the name that way raise TypeError on the first request.
No model calls and no network.
"""

from __future__ import annotations

import inspect
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient

from auditless import fastapi_app


def _reject_positional(name: str, *args: object, **kwargs: object) -> None:
    del name, kwargs
    if args:
        raise TypeError(
            "get_logger() takes 1 positional argument but 3 positional arguments "
            "(and 1 keyword-only argument) were given"
        )


def test_build_fastapi_disables_telemetry_when_get_logger_rejects_positional(
    monkeypatch,
):
    import opentelemetry._logs as logs

    monkeypatch.setattr(logs, "get_logger", _reject_positional)
    assert fastapi_app._disable_native_telemetry() is True

    app = fastapi_app.build_fastapi(title="compat")
    if "telemetry" in inspect.signature(FastAPI).parameters:
        telemetry = app._telemetry
        assert telemetry["tracing"] is False
        assert telemetry["metrics"] is False
        assert telemetry["logs"] is False

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_build_fastapi_keeps_telemetry_when_the_positional_call_works(monkeypatch):
    import opentelemetry._logs as logs

    monkeypatch.setattr(logs, "get_logger", lambda *args, **kwargs: None)
    assert fastapi_app._disable_native_telemetry() is False

    app = fastapi_app.build_fastapi(title="compat")
    if "telemetry" in inspect.signature(FastAPI).parameters:
        telemetry = app._telemetry
        assert telemetry["tracing"] is True
        assert telemetry["metrics"] is True
        assert telemetry["logs"] is True


def test_build_fastapi_keeps_an_explicit_telemetry_setting(monkeypatch):
    import opentelemetry._logs as logs

    monkeypatch.setattr(logs, "get_logger", _reject_positional)
    app = fastapi_app.build_fastapi(
        title="compat",
        telemetry={"tracing": True, "metrics": True, "logs": False},
    )
    if "telemetry" in inspect.signature(FastAPI).parameters:
        assert app._telemetry["tracing"] is True
        assert app._telemetry["metrics"] is True
        assert app._telemetry["logs"] is False


def test_build_fastapi_omits_telemetry_when_the_argument_is_absent(monkeypatch):
    captured = {}

    def fake_fastapi(**kwargs):
        captured.update(kwargs)
        return "app"

    monkeypatch.setattr(
        fastapi_app.inspect, "signature", lambda _func: inspect.Signature()
    )
    monkeypatch.setattr(fastapi_app, "FastAPI", fake_fastapi)

    assert fastapi_app.build_fastapi(title="compat") == "app"
    assert captured == {"title": "compat"}


def test_disable_probe_ignores_missing_opentelemetry(monkeypatch):
    monkeypatch.setitem(sys.modules, "opentelemetry._logs", None)
    assert fastapi_app._disable_native_telemetry() is False
