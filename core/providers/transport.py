"""HTTP clients for model providers: certificates, proxies, logging and reuse."""

import asyncio
import logging
import os
import ssl
from collections.abc import Awaitable, Callable
from contextlib import suppress
from typing import TypeVar
from urllib.parse import urlsplit

import httpx2

MAX_CLIENTS = 4
# The libraries log what a server sends (its reason phrase and headers), which
# could echo the API key.
_PARENT_LOGGERS = ("httpx2", "httpcore2")
# Raised before the request is sent: no connection, TLS or name lookup refused,
# a proxy that would not connect, or an address the library cannot use. A service
# that never answers the connection ends in the caller's time limit instead, and
# is charged.
_UNSENT = (httpx2.ConnectError, httpx2.ProxyError, httpx2.UnsupportedProtocol)
# Statuses taken to mean that the request was refused and not billed. Confirm them
# for each paid service. Every other status is charged.
_UNBILLED_STATUSES = frozenset({400, 401, 403, 404, 405, 413, 415, 422, 429})
_CHILD_LOGGERS = tuple(
    f"httpcore2.{name}" for name in ("connection", "http11", "http2", "proxy", "socks")
)

Client = TypeVar("Client")


def quiet_loggers() -> None:
    """Hold the HTTP libraries' loggers at WARNING, or at a stricter level."""
    for name in _PARENT_LOGGERS:
        logger = logging.getLogger(name)
        if logger.level < logging.WARNING:
            logger.setLevel(max(logging.WARNING, logger.getEffectiveLevel()))
    for name in _CHILD_LOGGERS:
        logger = logging.getLogger(name)
        # One with no level of its own follows its parent.
        if logging.NOTSET < logger.level < logging.WARNING:
            logger.setLevel(logging.WARNING)


quiet_loggers()


def may_be_billed(exc: Exception) -> bool:
    """Whether a request that raised exc may have reached the service."""
    return not isinstance(exc, _UNSENT)


def status_may_be_billed(status: object) -> bool:
    return status not in _UNBILLED_STATUSES


def ssl_context() -> ssl.SSLContext:
    """SSL_CERT_FILE or SSL_CERT_DIR if set, otherwise the operating system's
    trust store.
    """
    cafile, capath = os.environ.get("SSL_CERT_FILE"), os.environ.get("SSL_CERT_DIR")
    if cafile or capath:
        return ssl.create_default_context(cafile=cafile, capath=capath)
    return httpx2.create_ssl_context()


def new_client(url: str, use_env_proxy: bool) -> httpx2.AsyncClient:
    """A client that follows no redirect, which could carry the key to another
    server, and sets no time limit, because the caller does. An empty URL is a
    provider's default, which is https.
    """
    quiet_loggers()
    return httpx2.AsyncClient(
        follow_redirects=False,
        timeout=None,
        trust_env=use_env_proxy,
        verify=True if urlsplit(url).scheme == "http" else ssl_context(),
    )


def cached(
    cache: dict[tuple[str, str, asyncio.AbstractEventLoop], Client],
    api_key: str,
    url: str,
    factory: Callable[[], Client],
) -> Client:
    """One client per key, URL and running event loop, so connections are reused.

    Each provider passes its own cache. A dropped client is not closed: a call
    may still be using it.
    """
    quiet_loggers()  # the application may have configured logging since
    key = (api_key, url, asyncio.get_running_loop())
    client = cache.get(key)
    if client is None:
        client = factory()
        for old in [old for old in cache if old[2].is_closed()]:
            del cache[old]
        while len(cache) >= MAX_CLIENTS:
            del cache[next(iter(cache))]
        cache[key] = client
    return client


async def aclose_cache(
    cache: dict[tuple[str, str, asyncio.AbstractEventLoop], Client],
    closer: Callable[[Client], Awaitable[None]],
) -> None:
    """Close and remove all cached clients for the current loop (and any closed loops)."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    for key in [k for k in cache if k[2].is_closed() or k[2] is loop]:
        client = cache.pop(key, None)
        if client is not None and loop is not None and key[2] is loop:
            with suppress(Exception):
                await closer(client)
