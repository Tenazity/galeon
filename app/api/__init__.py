"""Expose the legacy ASGI import path without coupling API package imports to app creation."""

from typing import Any

__all__ = ["app", "create_app", "lifespan"]


def __getattr__(name: str) -> Any:
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    from app import main

    return getattr(main, name)
