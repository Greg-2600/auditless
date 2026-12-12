"""Shared fixtures for dashboard API tests (live uvicorn + ApiClient)."""

import socket
import threading
import time

import pytest
import uvicorn

from auditless import dashboard
from auditless.client import ApiClient
from auditless.dashboard import app


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Live uvicorn + ApiClient; jobs and persistence isolated per test."""
    monkeypatch.setenv("AUDITLESS_DATA_DIR", str(tmp_path / "data"))
    dashboard.reset_store()
    dashboard._jobs.clear()
    dashboard._jobs_order.clear()
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    # Generous timeout: Windows CI runners are slow to serve first bytes.
    api = ApiClient(f"http://127.0.0.1:{port}", timeout=30.0)
    end = time.time() + 15
    while time.time() < end:
        try:
            api.health()
            break
        except Exception:  # server still booting
            time.sleep(0.1)
    else:
        raise AssertionError("test server did not start")
    yield api
    server.should_exit = True
    thread.join(timeout=10)
    dashboard.reset_store()
    dashboard._jobs.clear()
    dashboard._jobs_order.clear()


@pytest.fixture()
def asgi_client(tmp_path, monkeypatch):
    """In-process ASGI client for transport-sensitive guards.

    An unmatched route returns 404 without reading the request body. Over a
    real Windows socket that can surface as ConnectionResetError before the
    response reaches the client, so these checks stay in-process.
    """
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AUDITLESS_DATA_DIR", str(tmp_path / "data"))
    dashboard.reset_store()
    dashboard._jobs.clear()
    dashboard._jobs_order.clear()
    with TestClient(app) as api:
        yield api
    dashboard.reset_store()
    dashboard._jobs.clear()
    dashboard._jobs_order.clear()


def pytest_collection_modifyitems(items):
    """Pin the shared-target e2e mutation test last inside its module.

    Imported lazily so unit-test collection does not pay for it up front,
    and so this file does not import the docker suite at module import.
    """
    import test_e2e

    test_e2e.order_e2e_items(items)
