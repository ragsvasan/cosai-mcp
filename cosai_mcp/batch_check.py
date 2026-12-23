"""T10: does the server still execute JSON-RPC batches?

MCP removed batching in 2025-06-18.  A server that accepts it lets one request
fan out into unbounded work that per-request rate limits never see
(GHSA-f897-62hf-6gxq).  The check sends a small batch of ``ping``-class calls:
enough to show batches are executed, far too small to load the target.
"""
from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from cosai_mcp.config import ScanConfig
from cosai_mcp.harness.result import ProbeResult, make_probe_result
from cosai_mcp.protocol import (
    build_request_meta,
    request_metadata_headers,
    with_request_meta,
)

_BATCH_SIZE = 20
#: Batching was legal before this protocol revision.
_BATCH_REMOVED_IN = "2025-06-18"


def _result(
    suffix: str, *, passed: bool, detail: str, inconclusive: str | None = None,
) -> ProbeResult:
    return make_probe_result(
        probe_id=f"T10-batch-{suffix}",
        threat_id="T10",
        passed=passed,
        assertions=(),
        response={"_body": detail},
        inconclusive_reason=inconclusive,
    )


_BATCH_ID_RE = re.compile(rb'"cosai-batch-(\d+)"')


def _answered_items(body: bytes) -> int:
    """Distinct batch ids the server answered — result or error, truncated or not."""
    return len(set(_BATCH_ID_RE.findall(body)))


def _is_single_error(body: bytes) -> bool:
    text = body.decode("utf-8", errors="replace")
    lines = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    if len(lines) > 1:
        return False  # an error event followed by results is not a rejection
    try:
        parsed: Any = json.loads(lines[0] if lines else text)
    except (ValueError, RecursionError):
        return False
    return isinstance(parsed, dict) and "error" in parsed


async def _check_async(target_url: str, config: ScanConfig) -> list[ProbeResult]:
    from cosai_mcp.session import CLIENT_CAPABILITIES, CLIENT_INFO, MCPSession
    from cosai_mcp.transport.streamable_http import StreamableHTTPTransport

    transport = StreamableHTTPTransport(target_url, config)
    await transport.connect()
    try:
        # Offer a revision without batching: a server that echoes the scanner's
        # usual 2025-03-26 would make the check permanently inconclusive.
        info = await MCPSession(
            transport, config, target_url=target_url,
            follow_pages=False, legacy_protocol_version="2025-11-25",
        ).start()
        version = info.protocol_version
        if version < _BATCH_REMOVED_IN:
            return [_result("legacy", passed=False, detail="", inconclusive=(
                "The server negotiated a protocol revision in which JSON-RPC "
                "batching is legal. INCONCLUSIVE."))]
        modern = info.protocol_era == "modern"
        method = "server/discover" if modern else "ping"
        params: dict[str, Any] = (
            with_request_meta({}, build_request_meta(CLIENT_INFO, CLIENT_CAPABILITIES))
            if modern else {})
        batch = [
            {"jsonrpc": "2.0", "id": f"cosai-batch-{i}", "method": method, "params": params}
            for i in range(_BATCH_SIZE)
        ]
        headers = request_metadata_headers(method, params, version) if modern else {
            "MCP-Protocol-Version": version,
        }
        status, _, body = await asyncio.wait_for(
            transport.request_raw(
                "POST", transport.endpoint, content=json.dumps(batch).encode(),
                headers=headers, max_bytes=1024 * 1024,
            ),
            timeout=config.probe_timeout_seconds,
        )
    finally:
        await transport.close()

    # A 4xx that echoes the request back is a rejection, not execution.
    # One top-level error object is a rejection even if its data echoes the ids.
    single_error = 200 <= status < 300 and _is_single_error(body)
    answered = _answered_items(body) if 200 <= status < 300 and not single_error else 0
    if answered >= 2:
        return [_result("1", passed=False, detail=(
            f"The server processed a JSON-RPC batch ({answered} responses to one "
            f"request) although protocol {version} removed batching. Reject array "
            "bodies, or one request can fan out past rate limits."))]
    rejected = (400 <= status < 500 and status != 429) or single_error
    if rejected:
        return [_result("ok", passed=True, detail=f"Batch request rejected (HTTP {status}).")]
    return [_result("1", passed=False, detail="", inconclusive=(
        f"Batch request answered with HTTP {status} and no recognisable rejection. "
        "INCONCLUSIVE."))]


def scan_batch_support(target_url: str, config: ScanConfig) -> list[ProbeResult]:
    """Run the batch check; any failure to run is INCONCLUSIVE, never clean."""
    try:
        return asyncio.run(asyncio.wait_for(
            _check_async(target_url, config), timeout=config.probe_timeout_seconds * 4))
    except Exception as exc:  # noqa: BLE001
        return [_result("1", passed=False, detail="", inconclusive=(
            f"JSON-RPC batch check could not run ({type(exc).__name__}). INCONCLUSIVE."))]
