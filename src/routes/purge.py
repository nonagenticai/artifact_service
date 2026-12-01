"""Tenant-scoped artifact purge for tenant erasure (owner decision 2026-12-01).

The agent platform's tenant-erasure run calls these routes so an erased tenant leaves no
artifact behind: neither rows nor uploaded blobs nor derived render-cache objects. The caller is
the platform's erasure path holding a short-lived bundle licence for the tenant, so the tenant is
the LICENCE's own tenant (``request.state``), never a URL parameter — a leaked tenant licence can
therefore only ever purge that tenant's own artifacts.

Blobs are deleted BEFORE rows: a storage failure aborts with 502 and leaves every row in place,
so a retry still knows which storage keys to remove. Every delete treats 404 as success, so a
retry after a partial run is idempotent.

``/api/artifact-purge`` is deliberately outside ``/api/artifacts``: the cross-project router
serves ``/api/artifacts/{artifact_id}`` and a fixed extra segment there would shadow (or be
shadowed by) the UUID-typed path. It is added to ``PROTECTED_PREFIXES`` so ``AuthMiddleware``
authenticates it exactly like the rest of the surface.
"""

import logging
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.tenant import get_tenant_id
from core.config import get_settings
from core.database import get_db
from models import Artifact
from routes.artifacts import get_storage_service
from services import StorageService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/artifact-purge", tags=["artifacts"])

#: Upper bound on the derived-render prefix listing. A single artifact with more cached renders
#: than this is not a shape this deployment produces; the dry run's counts are the guard.
_LIST_MAX = 10_000


def _forbidden_tenant(tenant_id: str) -> bool:
    """System/platform tenants are inherited platform data and are never purgeable."""
    settings = get_settings()
    return (
        tenant_id == settings.system_tenant_id
        or tenant_id in settings.artifacts_platform_tenant_ids
    )


async def _counts(db: AsyncSession, tenant_id: str) -> tuple[int, int]:
    row = (
        await db.execute(
            select(func.count(Artifact.id), func.coalesce(func.sum(Artifact.size), 0)).where(
                Artifact.tenant_id == tenant_id
            )
        )
    ).one()
    return int(row[0]), int(row[1])


async def _plan(db: AsyncSession, tenant_id: str) -> dict[str, Any]:
    count, total_bytes = await _counts(db, tenant_id)
    projects = (
        await db.execute(
            select(Artifact.project_id, func.count(Artifact.id))
            .where(Artifact.tenant_id == tenant_id)
            .group_by(Artifact.project_id)
            .order_by(Artifact.project_id)
        )
    ).all()
    return {
        "tenant_id": tenant_id,
        "artifacts": count,
        "bytes": total_bytes,
        "projects": [{"project_id": str(p), "artifacts": int(n)} for p, n in projects],
        "already_erased": count == 0,
    }


@router.get(
    "",
    operation_id="artifact_purge_plan",
    summary="Dry run: what a tenant purge would delete",
)
async def purge_plan(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    """Counts for the calling licence's tenant; nothing is deleted."""
    tenant_id = await get_tenant_id(request)
    if _forbidden_tenant(tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "platform_tenant", "message": "a platform tenant is never purgeable"},
        )
    return await _plan(db, tenant_id)


@router.delete(
    "",
    operation_id="artifact_purge_execute",
    summary="Delete every artifact (rows and blobs) of the calling licence's tenant",
)
async def purge_execute(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    storage: Annotated[StorageService, Depends(get_storage_service)],
    confirm: Annotated[
        int | None, Query(ge=0, description="The live artifact count from the dry run")
    ] = None,
) -> dict[str, Any]:
    """
    Blast-radius confirmation mirrors ``DELETE /apps/{app_id}`` in the licensing service: an
    unconfirmed call that would destroy artifacts REFUSES with 409 and reports exactly what it
    would have destroyed (``artifact_purge_unconfirmed``); re-issue with ``?confirm=<count>``.
    A count that no longer matches is ``artifact_purge_count_mismatch`` — re-read the dry run.
    """
    tenant_id = await get_tenant_id(request)
    if _forbidden_tenant(tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "platform_tenant", "message": "a platform tenant is never purgeable"},
        )

    plan = await _plan(db, tenant_id)
    count: int = plan["artifacts"]
    if count == 0:
        return {
            "tenant_id": tenant_id,
            "rows_deleted": 0,
            "blobs_deleted": 0,
            "already_erased": True,
        }
    if confirm is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "artifact_purge_unconfirmed", **plan},
        )
    if confirm != count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "artifact_purge_count_mismatch", **plan},
        )

    rows = (
        (await db.execute(select(Artifact).where(Artifact.tenant_id == tenant_id))).scalars().all()
    )
    blobs_deleted = 0
    for artifact in rows:
        # Uploaded bytes.
        try:
            storage.delete_file(str(artifact.storage_key))
            blobs_deleted += 1
        except (httpx.HTTPError, OSError) as e:
            logger.error(f"artifact purge: blob delete failed for {artifact.id}: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "code": "blob_delete_failed",
                    "message": "no rows were deleted; retry the purge",
                    "artifact_id": str(artifact.id),
                },
            )
        # Derived renders: every metadata fingerprint, not only the current one.
        prefix = f"derived/{artifact.id}/"
        try:
            keys = storage.list_files(prefix, max_keys=_LIST_MAX)
            for key in keys:
                storage.delete_file(key)
                blobs_deleted += 1
        except (httpx.HTTPError, OSError) as e:
            logger.error(f"artifact purge: derived sweep failed for {artifact.id}: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "code": "blob_delete_failed",
                    "message": "no rows were deleted; retry the purge",
                    "artifact_id": str(artifact.id),
                },
            )

    # Blobs are gone; the rows go in one transaction (tags/reviews cascade).
    await db.execute(delete(Artifact).where(Artifact.tenant_id == tenant_id))
    await db.commit()
    logger.warning(
        "tenant_purged: tenant=%s artifacts=%d blobs=%d bytes=%d",
        tenant_id,
        len(rows),
        blobs_deleted,
        plan["bytes"],
    )
    return {
        "tenant_id": tenant_id,
        "rows_deleted": len(rows),
        "blobs_deleted": blobs_deleted,
        "bytes_freed": plan["bytes"],
        "already_erased": False,
    }
