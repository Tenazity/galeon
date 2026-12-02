from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.infrastructure.database import initialize_database


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    yield
