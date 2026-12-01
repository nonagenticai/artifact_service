"""Tenant artifact purge: dry run, blast-radius confirmation, blob-first deletion, idempotency.

The route is the agent's tenant-erasure path: the tenant is the licence's own (middleware sets
``request.state``), so these tests drive it with a fake tenant middleware exactly as the route
tests do, and prove the refusal shapes an operator relies on before an irreversible delete.
"""

import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid7

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-unit-tests-min-32-chars")
os.environ.setdefault("POSTGRES_PASSWORD", "test-password")
os.environ.setdefault("ENABLE_AUTH", "false")
os.environ.setdefault("ENABLE_VIRUS_SCANNING", "false")

from core.database import get_db  # noqa: E402
from routes.artifacts import get_storage_service  # noqa: E402
from routes.purge import router as purge_router  # noqa: E402
from tests.conftest import TEST_TENANT_A  # noqa: E402


def _artifact(storage_key: str = "projects/p/art.txt") -> MagicMock:
    art = MagicMock()
    art.id = uuid7()
    art.storage_key = storage_key
    return art


def _result(**kw) -> MagicMock:
    r = MagicMock()
    for name, value in kw.items():
        setattr(r, name, MagicMock(return_value=value))
    return r


def _scalars_result(rows: list) -> MagicMock:
    r = MagicMock()
    r.scalars.return_value.all.return_value = rows
    return r


def _db(results: list[MagicMock]) -> MagicMock:
    db = MagicMock()
    db.execute = AsyncMock(side_effect=results)
    db.commit = AsyncMock()
    return db


@pytest.fixture
def storage():
    s = MagicMock()
    s.delete_file = MagicMock()
    s.list_files = MagicMock(return_value=[])
    return s


def _client(db: MagicMock, storage: MagicMock) -> TestClient:
    app = FastAPI()
    app.include_router(purge_router)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_storage_service] = lambda: storage

    from starlette.middleware.base import BaseHTTPMiddleware

    class FakeTenantMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            request.state.tenant_id = TEST_TENANT_A
            request.state.user = {"user_id": TEST_TENANT_A, "tenant_id": TEST_TENANT_A}
            return await call_next(request)

    app.add_middleware(FakeTenantMiddleware)
    return TestClient(app)


def test_dry_run_reports_counts_and_projects(storage):
    db = _db(
        [
            _result(one=(2, 300)),
            _result(all=[(uuid7(), 2)]),
        ]
    )
    with _client(db, storage) as c:
        resp = c.get("/api/artifact-purge")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["artifacts"] == 2
    assert body["bytes"] == 300
    assert body["already_erased"] is False
    assert len(body["projects"]) == 1
    storage.delete_file.assert_not_called()


def test_unconfirmed_execute_refuses_with_the_radius(storage):
    db = _db([_result(one=(2, 300)), _result(all=[])])
    with _client(db, storage) as c:
        resp = c.delete("/api/artifact-purge")
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "artifact_purge_unconfirmed"
    assert detail["artifacts"] == 2
    db.commit.assert_not_called()
    storage.delete_file.assert_not_called()


def test_a_stale_count_mismatch_refuses(storage):
    db = _db([_result(one=(2, 300)), _result(all=[])])
    with _client(db, storage) as c:
        resp = c.delete("/api/artifact-purge", params={"confirm": 1})
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["code"] == "artifact_purge_count_mismatch"
    db.commit.assert_not_called()


def test_confirmed_execute_deletes_blobs_then_rows(storage):
    art = _artifact("projects/p/a.bin")
    storage.list_files.return_value = [f"derived/{art.id}/r1.pdf", f"derived/{art.id}/r2.png"]
    db = _db(
        [
            _result(one=(1, 100)),
            _result(all=[(uuid7(), 1)]),
            _scalars_result([art]),
            _result(),
        ]
    )
    with _client(db, storage) as c:
        resp = c.delete("/api/artifact-purge", params={"confirm": 1})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["rows_deleted"] == 1
    assert body["blobs_deleted"] == 3
    assert body["already_erased"] is False
    storage.delete_file.assert_any_call("projects/p/a.bin")
    storage.list_files.assert_called_once_with(f"derived/{art.id}/", max_keys=10_000)
    db.commit.assert_awaited()


def test_empty_tenant_is_already_erased_and_idempotent(storage):
    db = _db([_result(one=(0, 0)), _result(all=[])])
    with _client(db, storage) as c:
        resp = c.delete("/api/artifact-purge", params={"confirm": 0})
    assert resp.status_code == 200, resp.text
    assert resp.json()["already_erased"] is True
    storage.delete_file.assert_not_called()


def test_blob_failure_leaves_every_row_in_place(storage):
    import httpx

    art = _artifact()
    storage.delete_file.side_effect = httpx.ConnectError("storage down")
    db = _db(
        [
            _result(one=(1, 100)),
            _result(all=[(uuid7(), 1)]),
            _scalars_result([art]),
        ]
    )
    with _client(db, storage) as c:
        resp = c.delete("/api/artifact-purge", params={"confirm": 1})
    assert resp.status_code == 502, resp.text
    assert resp.json()["detail"]["code"] == "blob_delete_failed"
    db.commit.assert_not_called()


def test_a_platform_tenant_is_never_purgeable(storage):
    db = _db([_result(one=(0, 0)), _result(all=[])])
    fake_settings = MagicMock()
    fake_settings.system_tenant_id = TEST_TENANT_A
    fake_settings.artifacts_platform_tenant_ids = []
    with patch("routes.purge.get_settings", return_value=fake_settings):
        with _client(db, storage) as c:
            resp = c.get("/api/artifact-purge")
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "platform_tenant"
