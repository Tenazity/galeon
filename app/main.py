from __future__ import annotations

from fastapi import FastAPI

from app.core.lifespan import lifespan
from app.api.v1.router import api_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Galeon EASM",
        version="0.1.0",
        description=(
            "Authorization-first external exposure inventory. Active validation is "
            "limited to public DNS, TLS metadata, and HTTP HEAD checks on ports 80/443."
        ),
        lifespan=lifespan,
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(api_router)
    return app


app = create_app()
