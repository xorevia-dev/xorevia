"""Xorevia client for Python — see :mod:`xorevia_client._client` for the implementation."""

from ._client import (
    DEFAULT_BASE_URL,
    XoreviaClient,
    XoreviaConnectionError,
    XoreviaError,
    SystemResource,
    UsersResource,
    __version__,
    xorevia,
)

__all__ = [
    "DEFAULT_BASE_URL",
    "XoreviaClient",
    "XoreviaError",
    "XoreviaConnectionError",
    "SystemResource",
    "UsersResource",
    "xorevia",
    "__version__",
]
