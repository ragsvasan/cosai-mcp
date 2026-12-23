"""Streamable HTTP transport — MCP 2025-03-26 through 2026-07-28."""
from __future__ import annotations

import asyncio
import json
import secrets
import socket
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse

import httpx

from cosai_mcp.config import ScanConfig
from cosai_mcp.exceptions import DNSRebindingError, ResponseTooLargeError
from cosai_mcp.protocol import META_PROTOCOL_VERSION, request_metadata_headers
from cosai_mcp.transport.base import (
    Transport,
    check_dns_rebinding,
    check_redirect,
    resolve_and_pin,
)

# ---------------------------------------------------------------------------
# Response size cap — the target is hostile input to the scanner
# ---------------------------------------------------------------------------

_MAX_RESPONSE_BYTES = 10 * 1024 * 1024


class _CappedStream(httpx.AsyncByteStream):
    def __init__(self, inner: httpx.AsyncByteStream) -> None:
        self._inner = inner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in self._inner:
            total += len(chunk)
            if total > _MAX_RESPONSE_BYTES:
                raise ResponseTooLargeError(
                    f"response exceeded {_MAX_RESPONSE_BYTES} bytes"
                )
            yield chunk

    async def aclose(self) -> None:
        await self._inner.aclose()


def _cap_response(response: httpx.Response) -> httpx.Response:
    """Bound the body, and refuse encodings whose expansion we cannot bound."""
    if not isinstance(response, httpx.Response):
        return response
    encoding = response.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in ("", "identity"):
        # No server text in the message: callers substring-match error strings.
        raise ResponseTooLargeError("refusing content-encoded response")
    if isinstance(response.stream, httpx.AsyncByteStream):
        response.stream = _CappedStream(response.stream)
    return response


# ---------------------------------------------------------------------------
# IP-pinning HTTPX transport
# ---------------------------------------------------------------------------

def _same_origin_trailing_slash_variant(
    current: httpx.URL, location: str | None
) -> httpx.URL | None:
    """If *location* is exactly *current* with a trailing slash added or
    removed — and nothing else — return the canonical redirected-to URL.

    MCP server frameworks disagree on the mount convention: an ASGI
    ``Mount('/mcp')`` 307s ``/mcp`` -> ``/mcp/``, while FastMCP 3.x 307s the
    opposite way (``/mcp/`` -> ``/mcp``). Rather than guess, the transport
    adopts whichever variant the server redirects to on the first request of
    the session. Anything other than a same-origin, same-query, same-fragment
    trailing-slash toggle returns None so the normal redirect-suspicion check
    still applies there — this never widens redirect-following beyond that
    one narrow case.
    """
    if not location:
        return None
    try:
        target = current.join(location)
    except Exception:
        return None
    if (target.scheme, target.host, target.port) != (current.scheme, current.host, current.port):
        return None
    if target.query != current.query or target.fragment != current.fragment:
        return None
    if target.path == current.path or target.path.rstrip("/") != current.path.rstrip("/"):
        return None
    return target


class _PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """Custom HTTPX transport that enforces the pinned IP on every request.

    Rewrites the request URL host to the pinned IP before forwarding to the
    inner transport, so the kernel never re-resolves the hostname via DNS.
    Also re-resolves to detect mid-session DNS rebinding and surfaces
    redirect responses as SuspiciousRedirectError.
    """

    def __init__(
        self,
        pinned_ip: str,
        config: ScanConfig,
        *,
        inner: httpx.AsyncHTTPTransport | None = None,
    ) -> None:
        self._pinned_ip = pinned_ip
        self._config = config
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._redirect_canonicalized = False
        # Set once, if a same-origin trailing-slash redirect is transparently
        # resolved, so the owning StreamableHTTPTransport can update its
        # endpoint and stop hitting the wrong path on every later request.
        self.canonicalized_url: str | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise DNSRebindingError(f"Failed to resolve {host!r}: {exc}") from exc

        if results:
            # Prefer IPv4 to match the address family used by resolve_and_pin.
            results.sort(key=lambda r: 0 if r[0] == socket.AF_INET else 1)
            actual_ip: str = str(results[0][4][0])
            check_dns_rebinding(self._pinned_ip, actual_ip)

        # FIX: substitute the pinned IP into the URL so the inner transport
        # connects to the verified IP rather than re-resolving via kernel DNS.
        # The Host header in request.headers retains the original hostname.
        # sni_hostname preserves the original hostname for TLS SNI so SNI-gated
        # servers (Cloud Run, Cloudflare) don't reject the handshake when the
        # URL host is rewritten to a bare IP address.
        pinned_url = request.url.copy_with(host=self._pinned_ip)
        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=request.headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": host.encode()},
        )
        pinned_request.headers["accept-encoding"] = "identity"
        response = await self._inner.handle_async_request(pinned_request)

        # A same-origin, trailing-slash-only redirect is resolved here, once,
        # BEFORE check_redirect runs — this is the layer that actually sees
        # the 3xx first; StreamableHTTPTransport.send() never gets a response
        # object back once check_redirect raises, so canonicalization cannot
        # live downstream of it. The retry reuses the already-verified pinned
        # IP directly (no second DNS lookup — no new rebinding window) and is
        # bounded to exactly one extra round-trip per transport instance,
        # ever, via the one-shot latch.
        if not self._redirect_canonicalized:
            self._redirect_canonicalized = True
            if 300 <= response.status_code < 400:
                canonical = _same_origin_trailing_slash_variant(
                    request.url, response.headers.get("location")
                )
                if canonical is not None:
                    self.canonicalized_url = str(canonical)
                    retry_url = pinned_url.copy_with(path=canonical.path)
                    retry_request = httpx.Request(
                        method=request.method,
                        url=retry_url,
                        headers=request.headers,
                        stream=request.stream,
                        extensions={**request.extensions, "sni_hostname": host.encode()},
                    )
                    retry_request.headers["accept-encoding"] = "identity"
                    response = await self._inner.handle_async_request(retry_request)

        check_redirect(response.status_code)
        return _cap_response(response)

    async def aclose(self) -> None:
        await self._inner.aclose()


# ---------------------------------------------------------------------------
# StreamableHTTPTransport
# ---------------------------------------------------------------------------

class StreamableHTTPTransport(Transport):
    """MCP Streamable HTTP transport.

    Single-endpoint POST semantics.  Response is either:
    * ``application/json`` — direct JSON-RPC response
    * ``text/event-stream`` — SSE stream carrying one or more JSON-RPC messages

    Legacy (2025-03-26 … 2025-11-25): session affinity via the optional
    ``Mcp-Session-Id`` header.  Modern (2026-07-28, after
    ``set_protocol_version``): no session; every POST carries
    ``MCP-Protocol-Version`` / ``Mcp-Method`` / ``Mcp-Name`` request headers.
    """

    def __init__(self, base_url: str, config: ScanConfig) -> None:
        self._base_url = base_url.rstrip("/")
        self._config = config
        self._pinned_ip: str | None = None
        self._session_id: str | None = None
        self._protocol_version: str | None = None
        self._pinned_transport: _PinnedAsyncTransport | None = None
        self._client: httpx.AsyncClient | None = None
        self._recv_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)

        # Compute the single endpoint URL used for every POST.
        # If base_url already has a non-root path (user passed the full MCP URL),
        # use it as-is.  Otherwise, append mcp_path from config (user passed only
        # the origin and expects us to mount at the configured path).
        _parsed = urlparse(self._base_url)
        _url_path = _parsed.path
        if _url_path and _url_path not in ("/", ""):
            # Full URL supplied — use as-is. Caller is explicit about the path;
            # adding a trailing slash would cause 308s on Next.js/Nginx servers.
            self._endpoint = self._base_url.rstrip("/")
        else:
            _origin = f"{_parsed.scheme}://{_parsed.netloc}"
            # Trailing slash required for Starlette-mounted endpoints:
            # Mount('/mcp') issues a 307 to '/mcp/' without it.
            self._endpoint = _origin + config.mcp_path.rstrip("/") + "/"

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _next_id(self) -> str:
        return secrets.token_hex(8)

    def _build_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        # Modern servers have no protocol session; never echo a session id to them.
        if self._session_id and self._protocol_version is None:
            headers["Mcp-Session-Id"] = self._session_id
        if self._config.auth_header:
            headers["Authorization"] = self._config.auth_header
        elif self._config.auth_token:
            headers["Authorization"] = f"Bearer {self._config.auth_token}"
        if self._config.extra_request_headers:
            headers.update(self._config.extra_request_headers)
        return headers

    def _make_rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
            "params": params,
        }

    def set_protocol_version(self, version: str | None) -> None:
        self._protocol_version = version

    @property
    def endpoint(self) -> str:
        """The MCP endpoint URL every JSON-RPC POST goes to."""
        return self._endpoint

    def same_origin(self, url: str) -> bool:
        """True if *url* has the MCP endpoint's scheme, host, and port."""
        a, b = httpx.URL(self._endpoint), httpx.URL(url)
        return (a.scheme, a.host, a.port) == (b.scheme, b.host, b.port)

    async def request_raw(
        self,
        method: str,
        url: str,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        max_bytes: int = 65_536,
    ) -> tuple[int, dict[str, str], bytes]:
        """Issue a non-JSON-RPC HTTP request to the SAME ORIGIN as the endpoint.

        Used for RFC 9728 Protected Resource Metadata discovery. Goes through
        the DNS-pinned client (no redirects, no proxy env); refuses any URL on
        a different origin (locked contract: destinations are never
        server-controlled — Mnemo dec_451b2d49f9). The body is capped at
        *max_bytes*; returns (status, lowercase headers, body).
        """
        if self._client is None:
            raise RuntimeError("Transport not connected — call connect() first")
        if not self.same_origin(url):
            raise ValueError("request_raw refuses cross-origin URLs")
        req_headers = {k: v for k, v in self._build_headers().items()
                       if k.lower() != "content-type"} if content is None else self._build_headers()
        if headers:
            req_headers.update(headers)
        # Never let the server choose a decompression ratio: ask for identity,
        # read RAW bytes under the cap, and refuse any encoded body — a
        # gzip-of-gzip bomb would otherwise inflate before the cap is checked
        # (adversary PRM EXPLOIT 9).
        req_headers["Accept-Encoding"] = "identity"
        async with self._client.stream(method, url, content=content, headers=req_headers) as resp:
            check_redirect(resp.status_code)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            if resp_headers.get("content-encoding", "identity").strip().lower() not in (
                "", "identity",
            ):
                raise ValueError("request_raw refuses content-encoded responses")
            body = b""
            async for chunk in resp.aiter_raw():
                body += chunk
                if len(body) > max_bytes:
                    body = body[:max_bytes]
                    break
            return resp.status_code, resp_headers, body

    # ------------------------------------------------------------------
    # Transport lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Resolve and pin the target IP, then create the httpx client."""
        parsed = urlparse(self._base_url)
        host: str = parsed.hostname or self._config.target_host or ""
        self._pinned_ip = resolve_and_pin(host, self._config)

        pinned_transport = _PinnedAsyncTransport(self._pinned_ip, self._config)
        self._pinned_transport = pinned_transport
        self._client = httpx.AsyncClient(
            transport=pinned_transport,
            follow_redirects=False,   # hard-coded, non-overridable
            trust_env=False,          # blocks HTTP_PROXY injection
            timeout=self._config.probe_timeout_seconds,
        )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # ------------------------------------------------------------------
    # Core send/recv/send_notification
    # ------------------------------------------------------------------

    async def send(
        self,
        method: str,
        params: dict[str, Any],
        override_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """POST a JSON-RPC request; return the parsed response.

        ``override_headers`` are merged on top of the standard headers for this
        single call only.  Used by probe execution to inject per-probe headers
        (e.g. a crafted Authorization token) without affecting the initialize
        handshake that precedes it.
        """
        if self._client is None:
            raise RuntimeError("Transport not connected — call connect() first")

        headers = self._build_headers()
        if self._protocol_version is not None:
            # The header mirrors the body: a probe that spoofs the _meta
            # protocolVersion must reach the server consistently, not trip an
            # accidental HeaderMismatch (adversary EXPLOIT 2).
            meta = params.get("_meta")
            body_version = meta.get(META_PROTOCOL_VERSION) if isinstance(meta, dict) else None
            version = body_version if isinstance(body_version, str) else self._protocol_version
            headers.update(request_metadata_headers(method, params, version))
        # Applied last so probes can deliberately send mismatched or missing
        # request-metadata headers (T7 header/body-confusion checks).
        if override_headers:
            headers.update(override_headers)
        payload = self._make_rpc(method, params)
        response = await self._client.post(
            self._endpoint,
            content=json.dumps(payload).encode(),
            headers=headers,
        )

        check_redirect(response.status_code)

        # If _PinnedAsyncTransport transparently resolved a same-origin
        # trailing-slash redirect on this (or an earlier) call, adopt the
        # corrected endpoint so every later request goes straight to the
        # right path instead of redirect-dancing every time.
        if self._pinned_transport is not None and self._pinned_transport.canonicalized_url:
            self._endpoint = self._pinned_transport.canonicalized_url

        content_type = response.headers.get("content-type", "")

        # The session id lives on the HTTP response headers regardless of
        # body framing — capture it before branching on content-type so an
        # SSE-framed initialize (FastMCP and other spec-compliant servers)
        # doesn't leave _session_id unset.
        if sid := response.headers.get("Mcp-Session-Id"):
            self._session_id = sid

        if "text/event-stream" in content_type:
            data = await self._consume_sse_response(response)
        else:
            data = response.json()
        # Inject HTTP metadata for response.status_code and response.header.* assertions
        if isinstance(data, dict):
            data["_status_code"] = response.status_code
            data["_headers"] = {k.lower(): v for k, v in response.headers.items()}
        return data

    async def send_notification(self, notification: dict[str, Any]) -> None:
        """POST a pre-built JSON-RPC notification (no id, fire-and-forget)."""
        if self._client is None:
            return
        try:
            response = await self._client.post(
                self._endpoint,
                content=json.dumps(notification).encode(),
                headers=self._build_headers(),
            )
            check_redirect(response.status_code)
        except Exception:  # noqa: BLE001, S110
            pass  # notifications are fire-and-forget

    # Hard caps so a hostile server cannot inflate scan wall-time by holding
    # an SSE stream open or dribbling keepalive bytes forever (M-3).  These
    # are independent of the per-probe multiprocessing OS-kill — that is the
    # outer backstop; this is the in-band defence.
    _SSE_MAX_LINES = 10_000

    async def _consume_sse_response(self, response: httpx.Response) -> dict[str, Any]:
        """Return the first complete JSON-RPC SSE event as a dict.

        Returns as soon as the first ``data:`` event is parsed — the whole
        stream is *not* drained.  An explicit read deadline (the configured
        probe timeout) bounds how long a slow/trickling server can stall this
        coroutine, and a hard line cap bounds memory/CPU.  A hostile target
        can therefore no longer hold a process slot for the full probe
        timeout per probe by never closing the stream.
        """
        deadline = self._config.probe_timeout_seconds

        async def _read_first() -> dict[str, Any]:
            event_data: str | None = None
            line_count = 0
            async for line in response.aiter_lines():
                line_count += 1
                if line_count > self._SSE_MAX_LINES:
                    raise TimeoutError(
                        "SSE stream exceeded line cap without a complete "
                        "JSON-RPC message — treating hostile/oversized stream "
                        "as a failed probe."
                    )
                line = line.strip()
                if line.startswith("data:"):
                    event_data = line[len("data:"):].strip()
                elif line == "" and event_data is not None:
                    parsed: dict[str, Any] = json.loads(event_data)
                    return parsed
            raise TimeoutError(
                "SSE stream ended without a complete JSON-RPC message."
            )

        return await asyncio.wait_for(_read_first(), timeout=deadline)

    async def recv(self) -> dict[str, Any]:
        """Return the next queued server-sent message."""
        return await self._recv_queue.get()
