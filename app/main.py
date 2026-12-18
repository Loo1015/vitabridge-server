from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.admin import router as admin_router
from app.auth.mailer import Mailer, build_mailer
from app.auth.router import router as auth_router
from app.auth.security import SlidingWindowRateLimiter
from app.config import Settings, get_settings
from app.crypto import PayloadCipher, PayloadCryptoError
from app.dashboard import router as dashboard_router
from app.db.session import Database
from app.diagnostics import DiagnosticReportRequest
from app.diagnostics import router as diagnostics_router
from app.downloads import router as downloads_router
from app.ingest.router import router as ingest_router
from app.ingest.schemas import IngestRequest
from app.mcp_server.demo_data import DemoRuntime
from app.mcp_server.rest_router import router as health_router
from app.mcp_server.server import build_mcp_asgi_app, build_mcp_server
from app.state import AppRuntime
from app.tasks.retention import run_retention_loop
from app.updates import router as updates_router

LOG = logging.getLogger("vitabridge.app")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies strict no-store/no-index headers without ever touching or logging request bodies."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Cache-Control", "no-store, private")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        return response


class McpPathRewriteMiddleware:
    """Rewrites exact `/mcp` requests to `/mcp/` so POST clients never hit a 307 redirect."""

    def __init__(self, app) -> None:
        self._app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http" and scope.get("path") == "/mcp":
            scope = dict(scope, path="/mcp/", raw_path=b"/mcp/")
        await self._app(scope, receive, send)


def create_app(settings: Settings | None = None, *, mailer: Mailer | None = None) -> FastAPI:
    cfg = settings or get_settings()
    cfg.validate_runtime()
    cipher = PayloadCipher.from_env_value(cfg.data_encryption_key)
    db = Database(cfg.database_url)
    resolved_mailer = mailer if mailer is not None else build_mailer(cfg)
    runtime = AppRuntime(
        settings=cfg,
        db=db,
        cipher=cipher,
        auth_limiter=SlidingWindowRateLimiter(cfg.auth_rate_limit_per_minute, window_seconds=60.0),
        mailer=resolved_mailer,
        email_ip_limiter=SlidingWindowRateLimiter(
            cfg.email_code_ip_max_per_hour, window_seconds=3600.0
        ),
        email_subnet_limiter=SlidingWindowRateLimiter(
            cfg.email_code_subnet_max_per_hour, window_seconds=3600.0
        ),
        diagnostic_ip_limiter=SlidingWindowRateLimiter(6, max_keys=4096),
        diagnostic_total_limiter=SlidingWindowRateLimiter(60),
        ingest_account_limiter=SlidingWindowRateLimiter(
            cfg.ingest_rate_limit_per_hour,
            window_seconds=3600.0,
            max_keys=10_000,
        )
        if cfg.ingest_rate_limit_per_hour > 0
        else None,
        dashboard_account_limiter=SlidingWindowRateLimiter(
            cfg.dashboard_rate_limit_per_minute,
            window_seconds=60.0,
            max_keys=10_000,
        )
        if cfg.dashboard_rate_limit_per_minute > 0
        else None,
        demo=DemoRuntime(),
        demo_ip_limiter=SlidingWindowRateLimiter(
            cfg.demo_rate_limit_per_minute,
            window_seconds=60.0,
            max_keys=10_000,
        )
        if cfg.demo_rate_limit_per_minute > 0
        else None,
        demo_global_limiter=SlidingWindowRateLimiter(
            cfg.demo_global_rate_limit_per_minute,
            window_seconds=60.0,
        )
        if cfg.demo_global_rate_limit_per_minute > 0
        else None,
    )

    mcp_server = build_mcp_server(runtime)
    mcp_asgi = build_mcp_asgi_app(mcp_server, runtime)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await db.init_schema()
        stop_event = asyncio.Event()
        purge_task = asyncio.create_task(
            run_retention_loop(db, cfg.purge_interval_minutes, stop_event)
        )
        # Start the mcp 2.x session manager task group alongside FastAPI lifespan.
        async with mcp_server.session_manager.run():
            try:
                yield
            finally:
                stop_event.set()
                purge_task.cancel()
                try:
                    await purge_task
                except asyncio.CancelledError:
                    pass
                if runtime.demo is not None:
                    await runtime.demo.close()
                await db.close()

    app = FastAPI(
        title="VitaBridge Server",
        version="0.1.0",
        description=(
            "Open-source rolling hot-cache server for VitaBridge exposing email/password "
            "(and optional anonymous) accounts, read-only REST APIs (/v1/health/*), programmable "
            "Web Dashboard APIs (/v1/dashboard/*), and stateless remote MCP (/mcp). HTTPS transport "
            "+ optional AES-256-GCM database payload encryption at rest (NOT end-to-end encrypted)."
        ),
        lifespan=lifespan,
    )
    app.state.runtime = runtime
    app.add_middleware(SecurityHeadersMiddleware)
    cors_origins = cfg.parsed_cors_allow_origins()
    cors_regex = cfg.cors_allow_origin_regex.strip() or None
    if cors_origins or cors_regex:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_origin_regex=cors_regex,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Accept", "If-None-Match"],
            expose_headers=["ETag", "Retry-After"],
            max_age=600,
        )
    app.add_middleware(McpPathRewriteMiddleware)

    # Privacy-hardened exception handlers: NEVER log request bodies, headers, or query strings.
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        safe_errors = [
            {"loc": list(err.get("loc", ())), "msg": err.get("msg", "invalid")}
            for err in exc.errors()[:10]
        ]
        LOG.warning("Request validation failed: method=%s path=%s count=%d", request.method, request.url.path, len(safe_errors))
        return JSONResponse(
            status_code=422,
            content={"code": "validation_error", "errors": safe_errors},
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if isinstance(exc.detail, dict):
            content = exc.detail
        else:
            content = {"code": "http_error", "detail": str(exc.detail)}
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)

    @app.exception_handler(PayloadCryptoError)
    async def crypto_exception_handler(request: Request, exc: PayloadCryptoError):
        LOG.error("Payload crypto error: method=%s path=%s type=%s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "code": "payload_decryption_error",
                "detail": "Stored payload could not be decrypted. Check DATA_ENCRYPTION_KEY.",
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        # Log class name + path only (no body, no query string, no token).
        LOG.error(
            "Unhandled server error: method=%s path=%s exc=%s",
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content={"code": "internal_error", "detail": "Internal server error."},
        )

    @app.get("/healthz", tags=["system"])
    async def healthz() -> dict[str, object]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "encryption_enabled": runtime.cipher.enabled,
            "retention_days": runtime.settings.retention_days,
            "backfill_retention_days": runtime.settings.backfill_retention_days,
        }

    app.include_router(auth_router)
    app.include_router(ingest_router)
    app.include_router(health_router)
    app.include_router(dashboard_router)
    app.include_router(diagnostics_router)
    app.include_router(updates_router)
    app.include_router(downloads_router)
    app.include_router(admin_router)
    app.mount("/mcp", mcp_asgi)

    def custom_openapi() -> dict[str, object]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        # /v1/ingest streams raw request bytes to enforce bounded anti-zip-bomb gzip
        # decompression, so register IngestRequest explicitly for OpenAPI and oasdiff.
        ingest_schema = IngestRequest.model_json_schema(
            ref_template="#/components/schemas/{model}"
        )
        defs = ingest_schema.pop("$defs", {})
        components = schema.setdefault("components", {}).setdefault("schemas", {})
        for def_name, def_schema in sorted(defs.items()):
            components[def_name] = def_schema
        components["IngestRequest"] = ingest_schema
        ingest_post = schema.get("paths", {}).get("/v1/ingest", {}).get("post")
        if isinstance(ingest_post, dict):
            ingest_post["requestBody"] = {
                "required": True,
                "description": (
                    "Batch health ingest envelope (supports optional Content-Encoding: gzip; "
                    "max 1 MiB compressed/decompressed, max 500 items per request)."
                ),
                "content": {
                    "application/json": {
                        "schema": {"$ref": "#/components/schemas/IngestRequest"}
                    }
                },
            }
        diagnostic_schema = DiagnosticReportRequest.model_json_schema(
            ref_template="#/components/schemas/{model}"
        )
        components.update(diagnostic_schema.pop("$defs", {}))
        components["DiagnosticReportRequest"] = diagnostic_schema
        schema["paths"]["/v1/diagnostics/reports"]["post"]["requestBody"] = {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/DiagnosticReportRequest"}
                }
            },
        }
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]

    return app


def get_app() -> FastAPI:
    return create_app()
