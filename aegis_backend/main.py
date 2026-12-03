from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .cloud_worker_bundle import build_cloud_worker_zip
from .config import get_settings
from .database import JobDatabase
from .service import AegisEngineService, HttpServiceError
from .worker import ScanWorker


class ResourceLimitsIn(BaseModel):
    max_ports: int | None = Field(default=None, ge=0, le=65535)
    request_timeout_sec: int | None = Field(default=None, ge=2, le=30)
    max_duration_sec: int | None = Field(default=None, ge=15, le=3600)
    concurrency: int | None = Field(default=None, ge=1, le=32)
    crawl_depth: int | None = Field(default=None, ge=0, le=5)


class CreateJobIn(BaseModel):
    target: str = Field(..., min_length=1, max_length=512)
    profile_id: str = Field(default="standard_audit", min_length=1, max_length=64)
    authorization_confirmed: bool = Field(...)
    resource_limits: ResourceLimitsIn | None = None


def create_app() -> FastAPI:
    settings = get_settings()
    db = JobDatabase(settings.db_path)
    worker = ScanWorker(db, settings)
    service = AegisEngineService(settings=settings, db=db, worker=worker)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        worker.start()
        try:
            yield
        finally:
            worker.stop()
            db.close()

    app = FastAPI(
        title="AEGIS-AI Vulnerability Assessment Engine",
        version="2.0.0",
        description="Real evidence-based vulnerability scanner & SQLite persistent worker engineered by Eng. Hosam Marzah.",
        lifespan=lifespan,
    )

    allowed_origins_raw = os.environ.get("AEGIS_ALLOWED_ORIGINS", "").strip()
    allowed_origins = [o.strip() for o in allowed_origins_raw.split(",") if o.strip()]
    if allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=allowed_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-API-Key"],
        )

    def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
        try:
            service.verify_api_key(x_api_key)
        except HttpServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message})

    @app.get("/health")
    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return service.health()

    @app.get("/api/v1/capabilities", dependencies=[Depends(require_api_key)])
    def capabilities() -> dict[str, Any]:
        return service.capabilities()

    @app.get("/api/v1/profiles", dependencies=[Depends(require_api_key)])
    def profiles() -> dict[str, Any]:
        return service.list_profiles()

    @app.post("/api/v1/jobs", dependencies=[Depends(require_api_key)], status_code=201)
    def create_job(body: CreateJobIn) -> dict[str, Any]:
        try:
            payload = body.model_dump(exclude_none=True)
            return service.create_job(payload)
        except HttpServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message})

    @app.get("/api/v1/jobs", dependencies=[Depends(require_api_key)])
    def list_jobs(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
        return service.list_jobs(limit=limit)

    @app.get("/api/v1/jobs/{job_id}", dependencies=[Depends(require_api_key)])
    def get_job(job_id: str) -> dict[str, Any]:
        try:
            return service.get_job(job_id)
        except HttpServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message})

    @app.post("/api/v1/jobs/{job_id}/cancel", dependencies=[Depends(require_api_key)])
    def cancel_job(job_id: str) -> dict[str, Any]:
        try:
            return service.cancel_job(job_id)
        except HttpServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message})

    @app.get("/api/v1/jobs/{job_id}/report", dependencies=[Depends(require_api_key)])
    def export_report(job_id: str, format: str = Query(default="json")) -> Response:
        try:
            ctype, content, filename = service.export_report(job_id, fmt=format)
            return Response(
                content=content,
                media_type=ctype,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except HttpServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message})

    @app.get("/api/v1/bundle/aegis-cloud-worker.zip", dependencies=[Depends(require_api_key)])
    def download_bundle() -> Response:
        data = build_cloud_worker_zip()
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="aegis-cloud-worker.zip"'},
        )

    return app


app = create_app()
