"""Tool schema discovery — DiscoveredTool dataclass and live tools/list introspection.

Calls the target server's tools/list once at scan start and parses each tool's
inputSchema (JSON Schema draft-07 subset).  The result is a frozen tuple of
DiscoveredTool objects cached for the session lifetime.

Security constraints (non-negotiable):
- No code execution from schema — only reads "type", "required", "properties"
- Schemas larger than 64 KB are silently skipped (schema bombing protection)
- Property count capped at 64 per tool (memory amplification protection — prevents
  a malicious schema with 2800 single-char properties from allocating 280 MB in the
  oversize synthesis path: 2800 × 100 KB = 280 MB)
- Tool names validated against an allowlist regex; names with template markers or
  control characters are rejected at ingestion (prevents {{target_url}} injection
  into synthesized payloads via DiscoveredTool.name)
- Description length capped at 4096 chars (prevents large-body report injection)
- Manifest capped at 256 tools (prevents iteration DoS in the parent process)
- All container fields frozen (MappingProxyType / tuple / frozenset)
- Failures are non-fatal — returns empty tuple, never raises to caller
"""
from __future__ import annotations

import asyncio
import json
import re
import types
from dataclasses import dataclass, field

from cosai_mcp.config import ScanConfig

# ---------------------------------------------------------------------------
# Size / count guards
# ---------------------------------------------------------------------------

# Schema bombing protection — reject inputSchema before parsing
_SCHEMA_SIZE_LIMIT_BYTES: int = 64 * 1024  # 64 KB

# Max properties per inputSchema.  Bounds memory in synthesis:
# at most _MAX_PROPERTIES string params × 100 KB oversize value = 6.4 MB / tool.
_MAX_PROPERTIES: int = 64

# Description length cap — prevents large injection via tool description
_MAX_DESCRIPTION_LEN: int = 4096

# Cap on number of tools returned by tools/list — prevents iteration DoS
_MAX_TOOLS_PER_MANIFEST: int = 256

# Passive scans see far more than the probe-safe view above: anything cut here
# is reported as uninspected, never dropped silently.
_MAX_SCAN_ENTRY_BYTES: int = 1024 * 1024
_MAX_SCAN_NAME_LEN: int = 256
_MAX_SCAN_DESCRIPTION_LEN: int = 65_536

# ---------------------------------------------------------------------------
# Tool name validation
#
# A malicious server can return tool names that contain template markers
# ({{target_url}}, {{session_id}}) which would be expanded by
# substitute_probe_payload() in the probe subprocess, making the scanner
# send a request to a target-controlled URL.  Validate at ingestion.
#
# Allowed characters: letters, digits, underscore, hyphen, dot, slash.
# (slash is used by some MCP method names; included for forward compatibility)
# Max length: 256 chars (well beyond any real MCP tool name).
# ---------------------------------------------------------------------------

_SAFE_TOOL_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,255}$")


def _validate_tool_name(name: str) -> bool:
    """Return True iff name is a safe MCP tool identifier.

    Rejects any name containing template markers ({{...}}), control characters,
    non-ASCII, or characters outside the allowlist.
    """
    return bool(_SAFE_TOOL_NAME_RE.match(name))


@dataclass(frozen=True)
class DiscoveredTool:
    """Frozen snapshot of a single tool's schema from a tools/list response.

    Attributes
    ----------
    name:
        The tool's exact name as returned by tools/list.  Validated against
        _SAFE_TOOL_NAME_RE at discovery time — guaranteed to contain no
        template markers or control characters.
    description:
        Human-readable description string, capped at _MAX_DESCRIPTION_LEN chars.
    input_schema:
        The raw inputSchema dict, frozen as MappingProxyType.
    string_params:
        Top-level parameters with JSON Schema type "string".  These are the
        primary injection targets for adversarial synthesis.
    numeric_params:
        Top-level parameters with type "integer" or "number".
    boolean_params:
        Top-level parameters with type "boolean".
    required_params:
        The set of parameter names listed in the schema's "required" array.
    """

    name: str
    description: str
    input_schema: types.MappingProxyType
    string_params: tuple[str, ...]
    numeric_params: tuple[str, ...]
    boolean_params: tuple[str, ...]
    required_params: frozenset[str]
    output_schema: types.MappingProxyType = field(
        default_factory=lambda: types.MappingProxyType({})
    )
    #: The whole tools/list entry, for passive metadata scans only.
    raw: types.MappingProxyType = field(default_factory=lambda: types.MappingProxyType({}))


class DiscoveredTools(tuple):
    """The probe-safe tools (tuple items) plus the passive-scan view.

    ``scan_tools`` holds every tool the server advertised, including ones whose
    names are unsafe to probe with.  ``gaps`` describes manifest content that
    could not be inspected.
    """

    scan_tools: tuple[DiscoveredTool, ...]
    gaps: tuple[str, ...]
    #: Set when the manifest could not be read at all (never the same as empty).
    failure: str | None

    def __new__(
        cls,
        safe: list[DiscoveredTool],
        scan_tools: list[DiscoveredTool],
        gaps: list[str],
        failure: str | None = None,
    ) -> DiscoveredTools:
        self = super().__new__(cls, safe)
        self.scan_tools = tuple(scan_tools)
        self.gaps = tuple(gaps)
        self.failure = failure
        return self


_MAX_SCAN_DEPTH: int = 64
_MAX_SCAN_NODES: int = 20_000


def _too_complex(value: object) -> bool:
    """Iterative: the recursive walkers downstream must never see more."""
    stack: list[tuple[object, int]] = [(value, 0)]
    count = 1
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: list[object] = list(node.values())
        elif isinstance(node, list):
            children = node
        else:
            continue
        count += len(children)
        if depth >= _MAX_SCAN_DEPTH or count > _MAX_SCAN_NODES:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _wrong_types(entry: dict) -> bool:
    expected = {"name": str, "description": str, "inputSchema": dict, "outputSchema": dict}
    return any(
        entry.get(key) is not None and not isinstance(entry[key], kind)
        for key, kind in expected.items()
    )


def _to_scannable(entry: object, index: int) -> tuple[DiscoveredTool | None, str | None]:
    """Return ``(tool for passive scanning, gap description)``."""
    if not isinstance(entry, dict):
        return None, f"tools/list entry #{index} is not an object"
    gap: str | None = None
    if _too_complex(entry):
        gap = f"tools/list entry #{index} is too large or too deeply nested to inspect"
        entry = {key: str(entry.get(key) or "")[:_MAX_SCAN_DESCRIPTION_LEN]
                 for key in ("name", "description")}
    name = str(entry.get("name", ""))
    description = str(entry.get("description") or "")
    if gap is None:
        if len(json.dumps(entry)) > _MAX_SCAN_ENTRY_BYTES:
            gap = f"tools/list entry #{index} is too large to inspect"
            entry = {}
        elif len(description) > _MAX_SCAN_DESCRIPTION_LEN or len(name) > _MAX_SCAN_NAME_LEN:
            gap = f"tools/list entry #{index} has an oversized name or description"
        elif _wrong_types(entry):
            gap = f"tools/list entry #{index} has a field of the wrong JSON type"
    schema = entry.get("inputSchema")
    schema = schema if isinstance(schema, dict) else {}
    output = entry.get("outputSchema")
    output = output if isinstance(output, dict) else {}
    try:
        string_p, numeric_p, boolean_p, required_p = _parse_input_schema(schema)
    except TypeError:
        string_p, numeric_p, boolean_p, required_p = (), (), (), frozenset()
    return DiscoveredTool(
        name=name[:_MAX_SCAN_NAME_LEN],
        description=description[:_MAX_SCAN_DESCRIPTION_LEN],
        input_schema=types.MappingProxyType(schema),
        string_params=string_p,
        numeric_params=numeric_p,
        boolean_params=boolean_p,
        required_params=required_p,
        output_schema=types.MappingProxyType(output),
        raw=types.MappingProxyType(entry),
    ), gap


# ---------------------------------------------------------------------------
# Internal schema parsing helpers
# ---------------------------------------------------------------------------

def _parse_input_schema(
    schema: object,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], frozenset[str]]:
    """Extract parameter names by type from a JSON Schema properties dict.

    Returns (string_params, numeric_params, boolean_params, required_params).
    Only top-level properties are inspected — nested objects are out of scope.
    Property count is capped at _MAX_PROPERTIES before iteration.
    Returns empty containers on any parse failure.
    """
    if not isinstance(schema, dict):
        return (), (), (), frozenset()

    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        return (), (), (), frozenset()

    # Cap property count before iteration — prevents oversize synthesis DoS.
    # A schema with 2800 single-char string properties (all within 64 KB) would
    # cause synthesis to allocate 2800 × 100 KB = 280 MB in the parent process.
    if len(properties) > _MAX_PROPERTIES:
        properties = dict(list(properties.items())[:_MAX_PROPERTIES])

    required_raw = schema.get("required", [])
    required_params: frozenset[str] = (
        frozenset(r for r in required_raw if isinstance(r, str))
        if isinstance(required_raw, list)
        else frozenset()
    )

    string_params: list[str] = []
    numeric_params: list[str] = []
    boolean_params: list[str] = []

    for name, prop in properties.items():
        if not isinstance(name, str) or not isinstance(prop, dict):
            continue
        typ = prop.get("type", "")
        if typ == "string":
            string_params.append(name)
        elif typ in ("integer", "number"):
            numeric_params.append(name)
        elif typ == "boolean":
            boolean_params.append(name)

    return tuple(string_params), tuple(numeric_params), tuple(boolean_params), required_params


def _tool_dict_to_discovered(tool_dict: object) -> DiscoveredTool | None:
    """Convert a single tools/list entry dict to a DiscoveredTool.

    Returns None on any parse failure — callers must handle None gracefully.

    Security checks applied at ingestion:
    - Tool name must match _SAFE_TOOL_NAME_RE (no template markers, no control chars)
    - inputSchema rejected if serialized size exceeds 64 KB
    - Properties count capped at _MAX_PROPERTIES (via _parse_input_schema)
    - Description capped at _MAX_DESCRIPTION_LEN
    """
    if not isinstance(tool_dict, dict):
        return None
    try:
        name = tool_dict.get("name", "")
        if not isinstance(name, str) or not name:
            return None

        # Validate tool name against allowlist (Sonnet P0 / Opus F3 fix).
        # Rejects names containing {{...}} which would be expanded by the template
        # substitution engine and could redirect probes to attacker-controlled URLs.
        if not _validate_tool_name(name):
            return None

        # Cap description to prevent large-body injection into reports (Opus F2)
        raw_desc = tool_dict.get("description") or ""
        description = str(raw_desc)[:_MAX_DESCRIPTION_LEN]

        raw_schema = tool_dict.get("inputSchema") or {}
        if not isinstance(raw_schema, dict):
            raw_schema = {}

        # Schema bombing protection — reject before parsing (Opus F1 layer 1)
        schema_bytes = json.dumps(raw_schema).encode()
        if len(schema_bytes) > _SCHEMA_SIZE_LIMIT_BYTES:
            return None  # silently skip oversized schema

        string_p, numeric_p, boolean_p, required_p = _parse_input_schema(raw_schema)

        return DiscoveredTool(
            name=name,
            description=description,
            input_schema=types.MappingProxyType(raw_schema),
            string_params=string_p,
            numeric_params=numeric_p,
            boolean_params=boolean_p,
            required_params=required_p,
        )
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Async discovery — creates an ephemeral session
# ---------------------------------------------------------------------------

async def _discover_tools_async(
    target_url: str,
    config: ScanConfig,
) -> tuple[DiscoveredTool, ...]:
    """Open an ephemeral session, call tools/list, parse inputSchema for each tool.

    Returns empty tuple on any network or parse failure.
    Caps the manifest at _MAX_TOOLS_PER_MANIFEST to prevent iteration DoS.
    """
    try:
        return await _discover_tools_async_raw(target_url, config)
    except Exception as exc:  # noqa: BLE001
        return _unreadable(exc)


def _unreadable(exc: BaseException) -> DiscoveredTools:
    return DiscoveredTools([], [], [], failure=f"tools/list could not be read "
                                              f"({type(exc).__name__})")


async def _discover_tools_async_raw(
    target_url: str,
    config: ScanConfig,
) -> tuple[DiscoveredTool, ...]:
    """As :func:`_discover_tools_async` but RAISES on failure, so callers can
    tell "the server exposes no tools" from "discovery failed"."""
    from cosai_mcp.session import MCPSession
    from cosai_mcp.transport.streamable_http import StreamableHTTPTransport

    transport = StreamableHTTPTransport(target_url, config)
    try:
        await transport.connect()
        session = MCPSession(transport, config, target_url=target_url)
        info = await session.start()
        tool_list = info.tool_manifest or []

        discovered: list[DiscoveredTool] = []
        scan_tools: list[DiscoveredTool] = []
        gaps: list[str] = []
        if session.manifest_truncated:
            gaps.append(f"tools/list was cut off: {session.manifest_truncated}")
        for index, entry in enumerate(tool_list, start=1):
            scannable, gap = _to_scannable(entry, index)
            if scannable is not None:
                scan_tools.append(scannable)
            if gap:
                gaps.append(gap)
            # Cap the probe-safe view (Opus F1 / F3 — prevents iteration DoS)
            if index <= _MAX_TOOLS_PER_MANIFEST:
                dt = _tool_dict_to_discovered(entry)
                if dt is not None:
                    discovered.append(dt)
        return DiscoveredTools(discovered, scan_tools, gaps)
    finally:
        try:
            await transport.close()
        except Exception:  # noqa: BLE001, S110
            pass


# ---------------------------------------------------------------------------
# Public synchronous API
# ---------------------------------------------------------------------------

def discover_tools(target_url: str, config: ScanConfig) -> tuple[DiscoveredTool, ...]:
    """Synchronously discover all tools from a live MCP server.

    Opens an ephemeral HTTP session, calls tools/list, and parses each tool's
    inputSchema.  Returns a frozen tuple of DiscoveredTool objects — one per
    tool that could be parsed successfully.

    Returns empty tuple on any failure (network error, parse error, handshake
    failure).  This function is intentionally non-fatal: discovery failure must
    not abort the scan; it just means adaptive synthesis is unavailable.

    Parameters
    ----------
    target_url:
        Base URL of the MCP server (e.g. "http://localhost:8080").
    config:
        ScanConfig for auth, MCP path, and network constraints.
    """
    try:
        # Total deadline (discover/initialize + tools/list): see detect_protocol_era.
        return asyncio.run(asyncio.wait_for(
            _discover_tools_async(target_url, config),
            timeout=config.probe_timeout_seconds * 4,
        ))
    except Exception as exc:  # noqa: BLE001
        return _unreadable(exc)


# ---------------------------------------------------------------------------
# Protocol-era detection (MCP 2026-07-28 vs legacy handshake)
# ---------------------------------------------------------------------------

async def _detect_protocol_era_async(target_url: str, config: ScanConfig) -> str | None:
    import dataclasses

    from cosai_mcp.protocol import EraDetection
    from cosai_mcp.session import MCPSession
    from cosai_mcp.transport.streamable_http import StreamableHTTPTransport

    transport = StreamableHTTPTransport(target_url, config)
    try:
        await transport.connect()
        probe_session = MCPSession(transport, config, target_url=target_url)
        detection = await asyncio.wait_for(
            probe_session.detect_era(), timeout=config.probe_timeout_seconds * 2
        )
    finally:
        try:
            await transport.close()
        except Exception:  # noqa: BLE001, S110
            pass
    if detection is EraDetection.MODERN:
        return "modern"
    if detection is not EraDetection.LEGACY:
        return None
    # Pin "legacy" only on POSITIVE evidence: discover is an unknown method, or
    # the legacy handshake actually succeeds. A generic 4xx refusal of discover
    # (e.g. an auth-gated modern server) must not pin legacy — that would make
    # modern-only disproof tests "not applicable" (round-4 FIX 1).
    if probe_session.discover_error_code == -32601:
        return "legacy"
    legacy_config = dataclasses.replace(config, protocol_era="legacy")
    legacy_transport = StreamableHTTPTransport(target_url, legacy_config)
    try:
        await legacy_transport.connect()
        await asyncio.wait_for(
            MCPSession(legacy_transport, legacy_config, target_url=target_url).start(),
            timeout=config.probe_timeout_seconds * 3,
        )
        return "legacy"
    except Exception:  # noqa: BLE001 — era undetermined; stay "auto"
        return None
    finally:
        try:
            await legacy_transport.close()
        except Exception:  # noqa: BLE001, S110
            pass


def detect_protocol_era(target_url: str, config: ScanConfig) -> str | None:
    """Return ``"modern"`` / ``"legacy"`` for the target, or None if undetermined.

    One ``server/discover`` round-trip.  None (auth rejection, 5xx, network
    failure, or a modern server we cannot speak to) means the caller should
    leave ``protocol_era="auto"`` so each session decides — and reports —
    for itself.  Never raises.
    """
    try:
        # Total deadline: this runs in the parent scan process, outside the
        # per-probe OS-kill backstop, and httpx timeouts are per-read — a
        # drip-feeding server must not stall the scan (adversary EXPLOIT 5).
        return asyncio.run(asyncio.wait_for(
            _detect_protocol_era_async(target_url, config),
            timeout=config.probe_timeout_seconds * 5,
        ))
    except Exception:
        return None


def discover_tools_checked(
    target_url: str, config: ScanConfig,
) -> tuple[DiscoveredTool, ...] | None:
    """Like :func:`discover_tools`, but ``None`` on failure instead of ``()``.

    ``()`` then means the server answered tools/list with no usable tools.
    Used where treating a failed discovery as "no tools" would fail OPEN
    (assurance promotion of tool-calling probes).
    """
    try:
        return asyncio.run(asyncio.wait_for(
            _discover_tools_async_raw(target_url, config),
            timeout=config.probe_timeout_seconds * 4,
        ))
    except Exception:
        return None
