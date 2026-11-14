"""BountyPilot FastAPI Application Core."""

import logging
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from bountypilot.api.routes import (
    ai,
    auth,
    dashboard,
    diagnostics,
    findings,
    interop,
    programs,
    recon,
    reports,
    retest,
    routes,
    scans,
    settings,
    targets,
    tools,
)
from bountypilot.core.config import get_app_config

logger = logging.getLogger("bountypilot")


def create_app() -> FastAPI:
    """Instantiate and configure the hardened BountyPilot FastAPI application."""
    config = get_app_config(reload=True)

    docs_url = None if (config.is_production or not config.enable_api_docs) else "/api/docs"
    redoc_url = None if (config.is_production or not config.enable_api_docs) else "/api/redoc"
    openapi_url = (
        None if (config.is_production or not config.enable_api_docs) else "/api/openapi.json"
    )

    app = FastAPI(
        title="BountyPilot API",
        description="Authorized Web Application Security Testing Workbench & Fix-and-Retest Engine",
        version="2.0.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )

    # Production vs Development CORS configuration
    if config.is_production:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=config.allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS", "HEAD"],
            allow_headers=["*"],
        )
    else:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Security Headers & Cache-Control Middleware
    @app.middleware("http")
    async def security_headers_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"

        # Sensitive API routes must never be cached by intermediaries or browsers
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"

        return response

    # Global 500 Exception Handler (sanitized in production, no stack trace leakage)
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled server exception during %s %s: %s",
            request.method,
            request.url.path,
            exc,
        )
        if config.is_production:
            return JSONResponse(
                status_code=500,
                content={
                    "error": "An internal server error occurred.",
                    "code": "INTERNAL_SERVER_ERROR",
                },
            )
        return JSONResponse(
            status_code=500,
            content={
                "error": "An internal server error occurred.",
                "detail": str(exc),
                "code": "INTERNAL_SERVER_ERROR",
            },
        )

    # Include API Routers under /api
    api_routers = [
        auth.router,
        programs.router,
        targets.router,
        dashboard.router,
        tools.router,
        ai.router,
        scans.router,
        recon.router,
        routes.router,
        findings.router,
        retest.router,
        reports.router,
        diagnostics.router,
        settings.router,
        interop.router,
    ]

    for r in api_routers:
        app.include_router(r, prefix="/api")

    @app.get("/api/health")
    def api_health() -> dict[str, str]:
        return {"status": "ok", "app": "BountyPilot", "version": "2.0.0"}

    # Mount frontend static files if built
    frontend_dist = Path("frontend/dist")
    if frontend_dist.is_dir():
        app.mount("/assets", StaticFiles(directory=frontend_dist / "assets"), name="assets")

        @app.get("/{full_path:path}", response_model=None)
        async def serve_spa(full_path: str) -> Response:
            if full_path.startswith("api"):
                return JSONResponse(status_code=404, content={"error": "Not Found"})
            file_candidate = frontend_dist / full_path
            if file_candidate.is_file():
                return FileResponse(file_candidate)
            return FileResponse(frontend_dist / "index.html")

    return app


app = create_app()
