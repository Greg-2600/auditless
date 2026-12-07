"""Regression tests for bounded audit pagination.

SQLite treats a negative LIMIT as unlimited, so an unvalidated
``?limit=-1`` (or an arbitrarily large value) could pull the whole audit
log into memory. The audit endpoint must reject such inputs the same way
the other paginated API routes do.
"""

import pytest

from auditless.dashboard import MAX_AUDIT_PAGE


@pytest.mark.parametrize("limit", [0, -1, MAX_AUDIT_PAGE + 1, 10**9])
def test_audit_limit_rejects_out_of_range(asgi_client, limit: int) -> None:
    response = asgi_client.get("/api/audit", params={"limit": limit})
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["status"] == 422


def test_audit_limit_accepts_maximum(asgi_client) -> None:
    response = asgi_client.get("/api/audit", params={"limit": MAX_AUDIT_PAGE})
    assert response.status_code == 200
    assert response.json() == []
