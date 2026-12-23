"""Python API — Scanner class, ScanResult, scrub_env, COVERAGE_MATRIX."""
from __future__ import annotations

import dataclasses
import datetime
import hashlib
import os
import re
import socket
import time
import types
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cosai_mcp.adversarial import AdversarialMode
from cosai_mcp.assurance import (
    AssuranceReport,
    EvidenceItem,
    LevelResult,
    evaluate_assurance,
    load_evidence,
)
from cosai_mcp.catalog.loader import CatalogLoader
from cosai_mcp.catalog.models import Severity, ThreatDefinition
from cosai_mcp.config import ScanConfig
from cosai_mcp.exceptions import ScannerInternalError, TargetUnreachableError
from cosai_mcp.harness.result import ProbeResult
from cosai_mcp.harness.runner import ProbeRunner
from cosai_mcp.profiles.models import ServerProfile
from cosai_mcp.stateful.harness import ScenarioResult, StatefulHarness
from cosai_mcp.stateful.scenarios import (
    t2_confused_deputy,
    t2_privilege_escalation_chain,
    t6_tool_shadowing_mid_session,
    t7_session_revocation,
    t7_session_token_binding,
)

# ---------------------------------------------------------------------------
# Coverage matrix — locked by three-engine architecture decision
# ---------------------------------------------------------------------------

COVERAGE_MATRIX: dict[str, str] = {
    "T1":  "black-box-prober",
    "T2":  "black-box-partial+stateful",
    "T3":  "black-box-prober",
    "T4":  "middleware-only+manifest",
    "T5":  "black-box-partial",
    "T6":  "black-box-partial+stateful",
    "T7":  "stateful",
    "T8":  "black-box-prober",
    "T9":  "middleware-only+manifest",
    "T10": "black-box-prober",
    "T11": "black-box-partial",
    "T12": "middleware-only",
}

# Categories only detectable via middleware instrumentation — cannot be probed
MIDDLEWARE_ONLY_CATEGORIES: frozenset[str] = frozenset({"T4", "T9", "T12"})

# Categories that test authentication enforcement — probes must run WITHOUT
# the configured auth token so they exercise the unauthenticated code path.
# The session setup (initialize/tools/list) still uses auth when provided.
AUTH_PROBE_CATEGORIES: frozenset[str] = frozenset({"T1"})

# ---------------------------------------------------------------------------
# Env scrubbing — strip secrets before subprocess spawn
#
# Design: scrub_env() returns a copy and never mutates the source dict.
# _apply_env_scrub() mutates os.environ in-place and is ONLY called from the
# CLI entry point (a short-lived process).  Library callers (Scanner.run())
# must NOT call _apply_env_scrub(); they receive the scrubbed env via
# ScanConfig.subprocess_env — passed explicitly to subprocesses, never by
# mutating the host process environment.
# ---------------------------------------------------------------------------

_SCRUB_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in [
        r".*_TOKEN$",
        r".*_KEY$",
        r".*_SECRET$",
        r".*_PASSWORD$",
        r".*_CREDENTIAL.*",
        r"AWS_.*",
        r"GOOGLE_APPLICATION_CREDENTIALS",
        r"GCP_.*",
        r"AZURE_.*",
        r"GH_.*",
        r"GITHUB_.*",
        # Connection-string variables that embed credentials (FIX [3])
        r"DATABASE_URL$",
        r"MONGODB_URI$",
        r"MONGO_URI$",
        r"REDIS_URL$",
        r"CELERY_BROKER_URL$",
        r"SMTP_.*",
        r"MAIL_PASSWORD$",
    ]
)


# cosai-mcp's OWN configuration variables. These are not target-bound
# credentials — they configure the scanner itself and several (notably the
# WP6 fleet signing key) are required IN-PROCESS for report/scorecard signing.
# They are never forwarded into a probe subprocess regardless (probes get a
# minimal filtered env), so exempting them from the secret-pattern scrub does
# not widen the subprocess attack surface. Without this exemption,
# COSAI_REPORT_SIGNING_KEY matches ``.*_KEY$`` and the fleet key is silently
# stripped before signing — defeating WP6 entirely in the CLI path.
_SCRUB_ALLOWLIST: frozenset[str] = frozenset({
    "COSAI_REPORT_SIGNING_KEY",
})


def scrub_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of ``env`` with sensitive vars removed.

    If ``env`` is None, reads ``os.environ`` at call time into a fresh dict.
    Never mutates the source mapping. cosai-mcp's own config vars
    (``_SCRUB_ALLOWLIST``) are preserved — they are scanner configuration,
    not target secrets.
    """
    source = env if env is not None else dict(os.environ)
    return {
        k: v for k, v in source.items()
        if k in _SCRUB_ALLOWLIST or not any(p.match(k) for p in _SCRUB_PATTERNS)
    }


def _apply_env_scrub() -> None:
    """Mutate ``os.environ`` in-place — CLI-only, called once at process start.

    Must NOT be called from library code (Scanner.run(), _run_scan()).
    Library paths should pass scrub_env() output to subprocess constructors.
    """
    for key in list(os.environ.keys()):
        if key in _SCRUB_ALLOWLIST:
            continue  # cosai's own config — needed in-process (e.g. WP6 key)
        if any(p.match(key) for p in _SCRUB_PATTERNS):
            del os.environ[key]


# ---------------------------------------------------------------------------
# Rate-limit backoff helper
# ---------------------------------------------------------------------------

_RETRY_AFTER_RE: re.Pattern[str] = re.compile(
    r"retry_after['\"]?\s*:\s*(\d+(?:\.\d+)?)", re.IGNORECASE
)


def _extract_retry_after(results: list) -> float | None:
    """Return retry_after seconds from the first -32029 result, or None.

    Checks both result.error (subprocess-level rejection during initialize) and
    result.response_body (server returned -32029 as a JSON-RPC error response).
    Both fields are HTML-escaped at ingestion, so unescape before matching.
    The -32029 digit check itself is safe on the escaped form (digits/minus
    are never HTML-escaped).
    """
    import html as _html_mod
    for r in results:
        for raw in (getattr(r, "error", None), getattr(r, "response_body", None)):
            if raw and "-32029" in raw:
                m = _RETRY_AFTER_RE.search(_html_mod.unescape(raw))
                if m:
                    return float(m.group(1))
        if getattr(r, "status_code", None) == 429:
            return None  # HTTP 429 without retry_after — caller uses probe_delay
    return None


# ---------------------------------------------------------------------------
# Pre-scan tool discovery (P10 — replaces _get_first_tool_name)
# ---------------------------------------------------------------------------

def _run_discovery(
    target_url: str,
    config: ScanConfig,
) -> tuple[str, tuple]:
    """Run tool discovery and return (first_tool_name, discovered_tools_tuple).

    Uses discover_tools() from cosai_mcp.discovery to get the full schema
    snapshot.  Falls back to ("ping", ()) on any failure so the scan proceeds
    with static catalog payloads (identical to pre-P10 behavior).

    Returns
    -------
    first_tool_name:
        The name of the first discovered tool, or "ping" when none found.
    discovered_tools:
        Tuple of DiscoveredTool objects (may be empty on failure).
    """
    from cosai_mcp.discovery import DiscoveredTool, discover_tools

    discovered: tuple[DiscoveredTool, ...] = discover_tools(target_url, config)
    first_name = discovered[0].name if discovered else "ping"
    return first_name, discovered


def _adversarial_safety_dict(threat: ThreatDefinition) -> dict[str, Any]:
    """Return the executable subset of a threat for adversarial safety checks.

    Reference URLs and remediation text are intentionally excluded: the enforcer
    is meant to inspect probe material that can influence requests, not metadata.
    """
    from cosai_mcp.harness.context import _to_json_safe

    return {
        "id": threat.id,
        "mode": threat.mode,
        "probes": [
            {
                "id": probe.id,
                "transport": probe.transport,
                "method": probe.method,
                "payload": _to_json_safe(probe.payload),
            }
            for probe in threat.probes
        ],
    }


# ---------------------------------------------------------------------------
# URL / connectivity helpers
# ---------------------------------------------------------------------------

def _parse_target(target: str) -> tuple[str, int, str]:
    """Parse ``target`` URL and return ``(host, port, normalised_url)``.

    Raises ``ValueError`` if the URL is missing scheme or hostname.
    """
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError(f"Invalid target URL — must include scheme and host: {target!r}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, port, target


def check_reachable(host: str, port: int, timeout: float = 5.0) -> None:
    """Attempt a TCP connection to ``host:port``.

    Raises ``TargetUnreachableError`` on failure.  This is the only network
    access the CLI makes before starting the full scan; it gives exit-code 3
    a clean, early signal path.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except (TimeoutError, OSError) as exc:
        raise TargetUnreachableError(
            f"Cannot reach {host}:{port} — {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Catalog helper
# ---------------------------------------------------------------------------

CATALOG_ROOT: Path = Path(__file__).parent.parent / "catalog"


def _canonical_threat(t: ThreatDefinition) -> dict[str, Any]:
    """Return a JSON-serialisable canonical view of a ThreatDefinition.

    Covers *every* security-relevant field — payloads, assertions, severity,
    remediation, provenance, mode — not just the id.  This is what binds a
    signed report to the exact catalog content that produced it (H-2): any
    modification to an assertion, payload, or severity changes the hash even
    when the threat id string is unchanged.
    """
    import types as _types
    from enum import Enum as _Enum

    def _plain(v: Any) -> Any:
        # Normalise frozen containers / enums into deterministic plain types.
        if isinstance(v, (_types.MappingProxyType, dict)):
            return {str(k): _plain(val) for k, val in sorted(v.items())}
        if isinstance(v, (tuple, list)):
            return [_plain(x) for x in v]
        if isinstance(v, _Enum):
            return v.value
        return v

    def _assertion(a: Any) -> dict[str, Any]:
        # compiled_pattern is a derived re2 object — `value` already captures
        # the pattern source, so hashing `value` covers regex tampering.
        return {
            "target": a.target,
            "operator": _plain(a.operator),
            "value": _plain(a.value),
        }

    def _probe(p: Any) -> dict[str, Any]:
        return {
            "id": p.id,
            "transport": p.transport,
            "method": p.method,
            "payload": _plain(p.payload),
            "assertions": [_assertion(a) for a in p.assertions],
            # Corroboration (schema 1.1) is security-relevant — it decides
            # whether a signal becomes a finding — so it MUST bind the hash.
            "corroboration": [_assertion(a) for a in p.corroboration],
            "probe_token": p.probe_token,
            "probe_count": p.probe_count,
            "probe_headers": _plain(p.probe_headers) if p.probe_headers else None,
            # Security-relevant (adversary-pass EXPLOIT 1, ENT-P0-1 review):
            # flips whether a JSON-RPC protocol error scores as a secure
            # PASS or is downgraded to INCONCLUSIVE — a catalog tampered to
            # change only this field must not hash identically.
            "protocol_error_is_expected": p.protocol_error_is_expected,
        }

    return {
        "schema_version": t.schema_version,
        "id": t.id,
        "category": t.category,
        "severity": _plain(t.severity),
        "cosai_ref": t.cosai_ref,
        "owasp_ref": t.owasp_ref,
        "cwe": list(t.cwe),
        "probes": [_probe(p) for p in t.probes],
        "remediation": t.remediation,
        "references": list(t.references),
        "provenance": _plain(t.provenance),
        "mode": t.mode,
        "confidence": _plain(t.confidence),
    }


def _catalog_hash(threats: list[ThreatDefinition]) -> str:
    """SHA-256 over the canonical content of every loaded threat definition.

    Binds a signed report to the exact catalog content (payloads, assertions,
    severities, remediation, provenance, mode) — not merely the set of threat
    ids.  A sabotaged catalog whose ids are unchanged now produces a *different*
    hash, restoring the tamper-evidence contract locked in CLAUDE.md (H-2).
    """
    import json as _json

    canonical = sorted(
        (_canonical_threat(t) for t in threats),
        key=lambda d: (d["id"], d["provenance"]),
    )
    blob = _json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScanResult:
    """Immutable result of a complete cosai-mcp scan.

    ``exit_code`` follows the locked semantics:
        0  clean — no findings at or above threshold
        1  findings at or above ``fail_on`` threshold
        2  scanner internal error (scan-incomplete counts as 2)
        3  target unreachable (set by caller, not by this dataclass)
    """
    target_url: str
    threats: tuple[ThreatDefinition, ...]
    probe_results: tuple[ProbeResult, ...]
    scenario_results: tuple[ScenarioResult, ...]
    scan_timestamp: str
    catalog_hash: str
    exit_code: int
    # CoSAI v2.0 Security Assurance Profile verdict when --assurance-level was
    # requested; None otherwise (additive, backward compatible).
    assurance: AssuranceReport | None = None

    @property
    def has_findings(self) -> bool:
        # WP2: a baseline-accepted (suppressed) finding is, by definition,
        # known and accepted — it must not drive report-trigger / IR decisions
        # any more than it drives the exit code.  It is still present in
        # probe_results so report builders that iterate directly still list it.
        failed_probes = any(
            not r.passed and not r.suppressed
            and r.inconclusive_reason is None  # inconclusive ≠ finding (see _findings)
            for r in self.probe_results
            if r.error is None
        )
        failed_scenarios = any(
            not r.passed and r.status == "complete" for r in self.scenario_results
        )
        return failed_probes or failed_scenarios

    @property
    def is_incomplete(self) -> bool:
        return any(r.status == "scan-incomplete" for r in self.scenario_results)


# ---------------------------------------------------------------------------
# Exit-code determination — implements fail_on severity threshold (FIX [5])
# ---------------------------------------------------------------------------

# Higher value = higher severity (threshold comparison: finding_rank >= threshold)
_SEVERITY_RANK: dict[str, int] = {
    "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}


def _determine_exit_code(
    probe_results: list[ProbeResult],
    scenario_results: list[ScenarioResult],
    fail_on: str,
    threat_severity: dict[str, Severity] | None = None,
) -> int:
    """Return 0, 1, or 2 based on scan results, respecting the fail_on threshold.

    ``threat_severity`` maps threat_id → Severity for threshold filtering.
    When not provided, all failed probes count as findings (conservative).

    Exit code 3 (unreachable) is set by the caller before ``_run_scan`` is invoked.
    """
    # scan-incomplete is always exit 2 — scanner could not verify the target
    if any(r.status == "scan-incomplete" for r in scenario_results):
        return 2

    # Probe errors (scanner crash in subprocess) → exit 2.
    # Timeouts and server-side rate-limit rejections are operational, not crashes —
    # the scanner ran correctly; the probe simply couldn't complete.  Exclude them
    # so a slow or rate-limiting server doesn't suppress real findings under exit 2.
    _OPERATIONAL_ERROR_MARKERS = ("timed out", "-32029")

    def _is_crash(r: ProbeResult) -> bool:
        if r.error is None:
            return False
        return not any(m in r.error for m in _OPERATIONAL_ERROR_MARKERS)

    if any(_is_crash(r) for r in probe_results):
        return 2

    threshold = _SEVERITY_RANK.get(fail_on.lower(), _SEVERITY_RANK["critical"])

    if threat_severity is not None:
        def _above_threshold(r: ProbeResult) -> bool:
            sev = threat_severity.get(r.threat_id)
            if sev is None:
                return True  # unknown severity: conservative, count it
            return _SEVERITY_RANK.get(sev.value, 0) >= threshold

        failed_probes = any(
            not r.passed
            and r.error is None
            and r.inconclusive_reason is None  # inconclusive ≠ finding
            and not r.suppressed              # WP2: baseline-accepted ≠ gating
            and _above_threshold(r)
            for r in probe_results
        )

        # Nothing verified: no clean pass exists above threshold AND every
        # non-passing probe above threshold errored (timed out / crashed).
        # Inconclusive probes are excluded — "couldn't test this condition" is
        # different from "scanner could not run". A single passed=True probe
        # above threshold (clean verdict) prevents exit 2.
        has_clean = any(
            r.passed and not r.suppressed and _above_threshold(r)
            for r in probe_results
        )
        if not has_clean:
            qualifying = [
                r for r in probe_results
                if not r.suppressed and not r.passed and _above_threshold(r)
            ]
            if qualifying and all(r.error is not None for r in qualifying):
                return 2
    else:
        failed_probes = any(
            not r.passed
            and r.error is None
            and r.inconclusive_reason is None  # inconclusive ≠ finding
            and not r.suppressed              # WP2: baseline-accepted ≠ gating
            for r in probe_results
        )

        has_clean = any(r.passed and not r.suppressed for r in probe_results)
        if not has_clean:
            qualifying = [r for r in probe_results if not r.suppressed and not r.passed]
            if qualifying and all(r.error is not None for r in qualifying):
                return 2

    # inconclusive scenarios don't trigger exit 1 — they weren't tested
    failed_scenarios = any(
        not r.passed and r.status not in ("inconclusive",)
        for r in scenario_results
    )

    if failed_probes or failed_scenarios:
        return 1

    return 0


# ---------------------------------------------------------------------------
# Core scan orchestration
# ---------------------------------------------------------------------------

def _validate_foreign_audience_token(token: str, target_url: str,
                                     auth_token: str | None, *, endpoint: str) -> None:
    """Guardrails for --foreign-audience-token (adversary PRM EXPLOITS 2/3).

    The token is handed to a server under test that may be hostile, so it must
    be a short-lived JWT for a DIFFERENT resource, never sent in cleartext to a
    remote host; and a working --auth-token must exist so a rejection is
    attributable to the audience, not to "any token is refused". Raises
    ValueError (exit 2) before any request is sent. The JWT is decoded without
    verification — only its claims' shape is checked, never trusted.
    """
    import base64
    import json as _json
    import math
    from urllib.parse import urlparse

    from cosai_mcp.wellknown import _canonical

    parsed = urlparse(target_url)
    if parsed.scheme != "https" and (parsed.hostname or "") not in (
        "localhost", "127.0.0.1", "::1",
    ):
        raise ValueError("--foreign-audience-token is refused for non-HTTPS remote "
                         "targets: the token would be sent in cleartext")
    if not auth_token:
        raise ValueError("--foreign-audience-token requires --auth-token (a token the "
                         "server accepts) so a rejection can be attributed to audience")
    parts = token.split(".")
    try:
        if len(parts) != 3:
            raise ValueError
        payload = _json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        if not isinstance(payload, dict):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise ValueError("--foreign-audience-token must be a JWT (header.payload.signature)"
                         ) from None
    aud = payload.get("aud")
    auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if not auds or not all(isinstance(a, str) and a for a in auds):
        raise ValueError("--foreign-audience-token must carry an 'aud' claim")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    # Normalized comparison against the target, its origin, and the actual MCP
    # endpoint (origin + mcp_path) — case / default-port variants of this
    # server's own audience must not pass (round-2 FIX 3).
    own = {_canonical(u) for u in (target_url, origin, endpoint)} - {None}
    if any(_canonical(a) in own for a in auds):
        raise ValueError("--foreign-audience-token's 'aud' names this server — it must be "
                         "a token for a DIFFERENT resource")
    exp = payload.get("exp")
    now = time.time()
    if not isinstance(exp, (int, float)) or not math.isfinite(exp) or exp <= now:
        raise ValueError("--foreign-audience-token must carry an unexpired 'exp'")
    if exp - now > 3600:
        raise ValueError("--foreign-audience-token must be short-lived (expires within 1 "
                         "hour): it is disclosed to the server under test — use a "
                         "sacrificial token for a test resource, never a production one")


def _run_scan(
    *,
    target: str,
    categories: list[str] | None,
    engine: str,
    allow_custom_catalog: bool,
    probe_timeout_seconds: float,
    catalog_root: Path,
    fail_on: str = "critical",
    allow_private_targets: bool = True,
    auth_token: str | None = None,
    read_token: str | None = None,
    foreign_audience_token: str | None = None,
    mcp_path: str = "/mcp",
    adaptive: bool = True,
    profile: ServerProfile | None = None,
    adversarial_mode: AdversarialMode | None = None,
    probe_delay_seconds: float = 0.0,
    baseline_path: Path | None = None,
    pii_strict: bool = False,
    stateful_method_overrides: dict[str, str] | None = None,
    tool_allowlist: tuple[str, ...] | None = None,
    expected_catalog_hash: str | None = None,
    protocol_era: str = "auto",
    assurance_level: int | None = None,
    evidence_dir: Path | None = None,
) -> ScanResult:
    """Orchestrate a complete scan and return a ``ScanResult``.

    Caller is responsible for:
    - Catching ``TargetUnreachableError`` before this call (check_reachable)
    - Mapping ``ScanResult.exit_code`` to the process exit code
    - Env scrubbing: CLI callers should call ``_apply_env_scrub()`` once at
      process start BEFORE calling this function.  Library callers must NOT
      call ``_apply_env_scrub()`` — the scrubbed env is passed to subprocesses
      via ScanConfig.

    Any unhandled exception from this function should be mapped to exit code 2.
    """
    host, port, target_url = _parse_target(target)
    scan_timestamp = datetime.datetime.now(datetime.UTC).isoformat()
    # Normalise once: every engine branch below compares the lowercase value.
    engine = engine.lower()

    if foreign_audience_token is not None:
        # Same endpoint derivation as StreamableHTTPTransport (full URL as-is,
        # else origin + effective mcp_path).
        _fa = urlparse(target_url)
        _fa_path = (profile.mcp_path if profile else None) or mcp_path
        _fa_endpoint = (
            target_url.rstrip("/") if _fa.path not in ("", "/")
            else f"{_fa.scheme}://{_fa.netloc}{_fa_path.rstrip('/')}/"
        )
        _validate_foreign_audience_token(
            foreign_audience_token, target_url, auth_token, endpoint=_fa_endpoint,
        )

    # CoSAI v2.0 assurance: validate the level and load operator evidence
    # BEFORE any probe runs — a bad manifest fails closed (ValueError → exit 2)
    # without spending a round-trip against the target.
    evidence_items: Mapping[str, EvidenceItem] = {}
    if evidence_dir is not None and assurance_level is None:
        raise ValueError("--evidence requires --assurance-level")
    if assurance_level is not None:
        if assurance_level not in (1, 2, 3, 4):
            raise ValueError(f"--assurance-level must be 1–4, got {assurance_level!r}")
        # A level claim must come from a FULL scan: filtering categories,
        # engines, or profile-skipped categories removes exactly the tests that
        # could disprove an attested control (adversary P1b EXPLOIT 2).
        if categories:
            raise ValueError("--assurance-level requires a full scan: remove --categories")
        if engine != "all":
            raise ValueError("--assurance-level requires --engine all")
        if allow_custom_catalog:
            raise ValueError(
                "--assurance-level cannot be combined with --allow-custom-catalog: "
                "untrusted custom probes must never count as proof of a control"
            )
        if protocol_era != "auto":
            raise ValueError(
                "--assurance-level requires --protocol-era auto: pinning an era can "
                "make modern-only disproof tests 'not applicable' on a modern target"
            )
        if profile is not None and profile.skip_categories:
            raise ValueError(
                f"--assurance-level cannot be combined with profile {profile.name!r}, "
                f"which skips {sorted(profile.skip_categories)}"
            )
        if evidence_dir is not None:
            manifest = load_evidence(evidence_dir)
            if _parse_target(manifest.target)[2] != target_url:
                raise ValueError(
                    "evidence.json 'target' does not match the scanned target — "
                    "evidence prepared for one deployment cannot attest another"
                )
            evidence_items = manifest.items

    # NOTE: _apply_env_scrub() is intentionally NOT called here (FIX [2]).
    # CLI callers call it once at process start; library callers must not mutate os.environ.

    # Apply profile overrides — profile wins over individual flags when set
    effective_mcp_path = (profile.mcp_path if profile else None) or mcp_path
    effective_auth_token = auth_token  # --auth-token always wins; profile only formats it
    effective_auth_header: str | None = None
    if effective_auth_token and profile and profile.auth_header_format:
        effective_auth_header = profile.auth_header_format.replace("{token}", effective_auth_token)

    config = ScanConfig(
        target_host=host,
        target_port=port,
        allow_private_targets=allow_private_targets,
        probe_timeout_seconds=probe_timeout_seconds,
        auth_token=effective_auth_token,
        read_token=read_token,
        foreign_audience_token=foreign_audience_token,
        mcp_path=effective_mcp_path,
        auth_header=effective_auth_header,
        probe_delay_seconds=probe_delay_seconds,
        pii_strict=pii_strict,
        stateful_method_overrides=stateful_method_overrides,
        tool_allowlist=tool_allowlist,
        protocol_era=protocol_era,
    )

    # Generate a unique scan ID for this run (used for canary traceability)
    scan_id = str(uuid.uuid4())

    # Validate adversarial dual opt-in before loading catalog; stamp scan_id
    adv_base = adversarial_mode or AdversarialMode()
    adv = dataclasses.replace(adv_base, scan_id=scan_id) if adv_base.enabled else adv_base
    if adv.enabled:
        adv.validate(target_url)

    # Load + filter catalog
    loader = CatalogLoader(
        catalog_root=catalog_root,
        allow_custom=allow_custom_catalog,
        allow_adversarial=adv.enabled,
    )
    all_threats = loader.load_all()

    effective_categories = _normalise_categories(categories)
    if effective_categories is not None:
        threats = [t for t in all_threats if t.category.upper() in effective_categories]
    else:
        threats = all_threats

    if adv.enabled:
        from cosai_mcp.adversarial.enforcer import check_no_external_endpoints

        for threat in threats:
            if "-ADV-" in threat.id.upper():
                check_no_external_endpoints(
                    _adversarial_safety_dict(threat),
                    target_url,
                    allow_stateful=adv.allow_stateful,
                )

    # Profile: filter out categories that don't apply to this server type
    if profile and profile.skip_categories:
        threats = [t for t in threats if t.category.upper() not in profile.skip_categories]
        if not threats:
            import warnings
            warnings.warn(
                f"Profile {profile.name!r} skip_categories filtered out all threats — "
                "the scan will run no probes and exit 0 (clean) with no evidence. "
                "Check your --categories filter or profile configuration.",
                stacklevel=3,
            )

    catalog_hash_ = _catalog_hash(threats)
    threat_severity = {t.id: t.severity for t in threats}

    # ENT-P0-1: a release gate must be reproducible — refuse to scan with a
    # catalog that has drifted from the pinned hash. Checked before any
    # probe runs (fail-closed, same pattern as the malformed-baseline
    # ValueError below: the CLI/Scanner map this to exit code 2), so a
    # rejected catalog never spends a round-trip against the target.
    if expected_catalog_hash is not None and catalog_hash_ != expected_catalog_hash:
        raise ValueError(
            f"Catalog hash mismatch: expected {expected_catalog_hash!r}, "
            f"but the loaded catalog hashes to {catalog_hash_!r}. The threat "
            "catalog changed since --expected-catalog-hash was pinned — "
            "refusing to scan with an unverified ruleset."
        )

    # MCP 2026-07-28 dual-era: detect the target's era once and pin it, so the
    # per-probe sessions (one process each) do not each spend a server/discover
    # round-trip. Undetermined (auth reject, 5xx, network) stays "auto" and
    # every session decides for itself — identical to the unpinned behaviour.
    requested_era = config.protocol_era
    if config.protocol_era == "auto":
        from cosai_mcp.discovery import detect_protocol_era
        detected_era = detect_protocol_era(target_url, config)
        if detected_era is not None:
            config = dataclasses.replace(config, protocol_era=detected_era)

    # --- Prober engine ---
    probe_results: list[ProbeResult] = []
    discovered_for_assurance: tuple[Any, ...] = ()
    if engine in ("prober", "all"):
        # P10: discover tool schemas once; use for adaptive payload synthesis.
        # discover_tools() is a superset of the old _get_first_tool_name() —
        # returns (first_tool_name, all_discovered_tools).  Falls back to
        # ("ping", ()) on failure so the scan proceeds identically to pre-P10.
        real_tool_name, discovered_tools = _run_discovery(target_url, config)
        discovered_for_assurance = tuple(discovered_tools or ())
        # Passive scans read every advertised tool, not just the probe-safe ones.
        scan_tools = tuple(getattr(discovered_tools, "scan_tools", discovered_tools) or ())
        manifest_gaps = getattr(discovered_tools, "gaps", ())
        probe_results.extend(_manifest_gap_results(
            manifest_gaps, getattr(discovered_tools, "failure", None), effective_categories,
        ))

        # T4: passive manifest scan — no probe sent, uses already-fetched manifest.
        # Runs whenever T4 is in scope (no category filter, or T4 explicitly requested).
        if effective_categories is None or "T4" in effective_categories:
            probe_results.extend(_scan_manifest_t4(scan_tools))  # noqa: E501

        # T9: passive Totem manifest scan — flags destructive tools missing two-stage commit.
        # Runs whenever T9 is in scope (no category filter, or T9 explicitly requested).
        if effective_categories is None or "T9" in effective_categories:
            probe_results.extend(_scan_manifest_t9(scan_tools))  # noqa: E501

        # T5: passive manifest secret/PII scan — credentials or PII embedded in
        # tool names/descriptions are a data-protection leak (and a poisoning
        # delivery vector).  --pii-strict widens to the broad-PII tier.
        if effective_categories is None or "T5" in effective_categories:
            probe_results.extend(
                _scan_manifest_t5(
                    scan_tools,
                    pii_strict=config.pii_strict,
                )
            )

        # T6: passive manifest integrity scan — tool-name collisions and tool
        # names within Levenshtein 1 of a reserved MCP method or another tool
        # (typosquat / shadowing).  Replaces the old T06-001/002 black-box probes
        # that only asserted tools/list succeeds (audit COV-02).
        if effective_categories is None or "T6" in effective_categories:
            probe_results.extend(_scan_manifest_t6(scan_tools))  # noqa: E501

        # T1: RFC 9728 Protected Resource Metadata discovery (CoSAI v2.0 SD-04):
        # same-origin GETs only, through the pinned transport (dec_451b2d49f9).
        if effective_categories is None or "T1" in effective_categories:
            from cosai_mcp.wellknown import scan_protected_resource_metadata
            probe_results.extend(scan_protected_resource_metadata(target_url, config))

        # T10: batch execution (removed in 2025-06-18) bypasses per-request limits.
        if effective_categories is None or "T10" in effective_categories:
            from cosai_mcp.batch_check import scan_batch_support
            probe_results.extend(scan_batch_support(target_url, config))

        # T3: passive tool-schema hygiene (external $ref, invalid x-mcp-header,
        # validator-DoS schema size) — MCP 2026-07-28 JSON Schema 2020-12 surface.
        if effective_categories is None or "T3" in effective_categories:
            probe_results.extend(
                _scan_manifest_t3_schema(scan_tools)
            )

        # T11: passive supply-chain scan — discovered tools vs the operator
        # allowlist (typosquat / unexpected-tool).  INCONCLUSIVE without an
        # allowlist, so T11 never false-greens on the vacuous legacy probe.
        if effective_categories is None or "T11" in effective_categories:
            probe_results.extend(
                _scan_manifest_t11(
                    scan_tools,
                    config.tool_allowlist,
                )
            )

        # A partial manifest cannot support an "all tools are clean" statement.
        if manifest_gaps:
            probe_results = [
                r for r in probe_results
                if not (r.probe_id.endswith("-clean") and r.passed)
            ]

        # Profile: remap discovered tool name through tool_name_map if present.
        # This ensures probes use the real server tool name instead of the
        # catalog placeholder ("ping") when the server uses a different name.
        if profile and profile.tool_name_map:
            real_tool_name = profile.apply_tool_name(real_tool_name)

        # For auth-testing categories (T1), probes must run without the auth
        # token — the test IS "does the server reject unauthenticated requests?"
        # Both auth_token and auth_header must be cleared: auth_header carries
        # the pre-formatted "Bearer <tok>" value set by profile, and takes
        # precedence over auth_token in the transport's _build_headers().
        # Unauthenticated probes keep the operator-requested era (normally
        # "auto") rather than the era pinned from the *authenticated* detection:
        # a dual-era server that gates its modern path but leaves the legacy
        # initialize open must still be caught (adversary EXPLOIT 3).
        no_auth_config = dataclasses.replace(
            config, auth_token=None, auth_header=None, protocol_era=requested_era,
        )

        ProbeRunner(config=config, target_url=target_url)
        for threat in threats:
            if threat.category.upper() in MIDDLEWARE_ONLY_CATEGORIES:
                continue  # middleware-only — not probeable from outside
            variables = {
                "target_url": target_url,
                "session_id": "cosai-scan",
                "tool_name": real_tool_name,
            }
            # T1 probes test auth enforcement — send them without the auth token.
            # pass_on_auth_reject=True: if the server rejects the unauthenticated
            # initialize, that IS correct behavior (auth enforced) → probe PASSES.
            is_auth_category = threat.category.upper() in AUTH_PROBE_CATEGORIES
            probe_config = no_auth_config if is_auth_category else config
            # An unauthenticated probe of a MODERN-only surface on a target the
            # authenticated scan detected as modern must run modern: under
            # "auto" a dual-era server's open legacy handshake would make it
            # "not applicable" and hide the modern-path flaw (adversary batch-2
            # EXPLOIT 2).
            if (
                is_auth_category
                and config.protocol_era == "modern"
                and any(p.requires_protocol_era == "modern" for p in threat.probes)
            ):
                probe_config = dataclasses.replace(no_auth_config, protocol_era="modern")
            probe_runner = ProbeRunner(config=probe_config, target_url=target_url)

            # Find the DiscoveredTool matching the tool under test.
            # adaptive=False (--no-adaptive) disables synthesis entirely.
            active_discovered_tool = None
            if adaptive and discovered_tools:
                # Match by tool name; fall back to first tool when no exact match
                # (covers probes that substitute {{tool_name}} at runtime).
                active_discovered_tool = next(
                    (t for t in discovered_tools if t.name == real_tool_name),
                    discovered_tools[0] if discovered_tools else None,
                )

            # For adversarial threats, generate a per-threat canary and inject it.
            # After the probe runs, detect whether the canary appeared in the response.
            is_adversarial_threat = adv.enabled and "-ADV-" in threat.id.upper()
            if is_adversarial_threat:
                canary = adv.make_canary(threat.id)
                variables["canary"] = canary.value
            else:
                canary = None

            raw_results = probe_runner.run_threat(
                threat,
                variables=variables,
                pass_on_auth_reject=is_auth_category,
                discovered_tool=active_discovered_tool,
            )

            # Honour retry_after from any -32029 rate-limit response so
            # subsequent probes don't immediately hit the active rate limiter.
            # Falls back to probe_delay_seconds when no rate-limit was seen.
            retry_after = _extract_retry_after(raw_results)
            delay = retry_after if retry_after is not None else config.probe_delay_seconds
            if delay > 0:
                time.sleep(delay)

            if is_adversarial_threat and canary is not None:
                import html as _html_mod

                from cosai_mcp.adversarial.canary import detect_canary as _detect
                annotated: list[ProbeResult] = []
                for r in raw_results:
                    raw_body = _html_mod.unescape(r.response_body)
                    hit = _detect(raw_body, canary)
                    annotated.append(dataclasses.replace(r, canary_detected=hit) if hit else r)
                probe_results.extend(annotated)
            else:
                probe_results.extend(raw_results)

    # --- Stateful engine ---
    scenario_results: list[ScenarioResult] = []
    if engine in ("stateful", "all"):
        run_all = effective_categories is None
        _stateful_scenarios = [
            (frozenset({"T2"}), t2_privilege_escalation_chain),
            (frozenset({"T2"}), t2_confused_deputy),
            (frozenset({"T6"}), t6_tool_shadowing_mid_session),
            (frozenset({"T7"}), t7_session_token_binding),
            (frozenset({"T7"}), t7_session_revocation),
        ]
        profile_skip = profile.skip_categories if profile else frozenset()
        harness = StatefulHarness(
            config=config,
            method_overrides=config.stateful_method_overrides,
        )
        for cats, factory in _stateful_scenarios:
            if cats & profile_skip:
                continue  # profile declares this category not applicable
            if run_all or cats & (effective_categories or set()):
                scenario = factory()
                result = harness.run_scenario(scenario, target_url)
                scenario_results.append(result)

    # --- WP2: apply .cosai-baseline suppression (inside the scan path) ---
    # Loaded fail-closed: a malformed baseline raises ValueError, which the
    # CLI/Scanner map to exit code 2 — a broken baseline must NEVER be silently
    # treated as "suppress nothing" or "suppress everything".  Suppressed
    # findings remain in probe_results (flagged) so reports still list them;
    # only the exit-code computation excludes them.
    if baseline_path is not None:
        from cosai_mcp.baseline import Baseline, apply_baseline

        baseline = Baseline.load(baseline_path)
        probe_results = apply_baseline(probe_results, baseline)

    exit_code = _determine_exit_code(
        probe_results, scenario_results, fail_on, threat_severity
    )
    assurance: AssuranceReport | None = None
    if assurance_level is not None:
        # Only catalog probes whose every probe targets the modern era are
        # promoted to required optional-link tests.
        # Fail closed: promote when the target was detected modern OR the era
        # could not be determined ("auto" left unpinned) — only a positively
        # LEGACY target makes modern-only probes genuinely not applicable
        # (round-2 B2R2-4; a non-auto --protocol-era is rejected up front).
        # Probes that need a real tool (tools/call) are not promoted when the
        # target exposed no tools — a secure server could never satisfy them
        # (round-2 B2R2-5).
        # An empty manifest counts as "no tools" only if a confirming discovery
        # SUCCEEDS with zero tools; a failed/timed-out discovery keeps the
        # promotion (fail closed — round-3 FIX 6).
        # Once the PRM check observed HTTP 401 (auth-required surface), the
        # audience test is applicable: skipping it (no --foreign-audience-token)
        # must not let AZ-06 be attested (adversary PRM EXPLOIT 5).
        # (round-2 FIX 2: a supplied credential proves the auth surface exists
        # regardless of how the target answers the unauthenticated probe.)
        auth_required_seen = (
            auth_token is not None or effective_auth_header is not None
            or any(
                r.threat_id == "T01"
                and (r.inconclusive_reason is None
                     or r.probe_id in ("T01-prm-5", "T01-prm-6"))
                for r in probe_results
            )
        )
        no_tools = False
        if not discovered_for_assurance:
            from cosai_mcp.discovery import discover_tools_checked
            confirmed = discover_tools_checked(target_url, config)
            # A tool with a probe-unsafe name (e.g. "fs.read") is still a tool.
            no_tools = confirmed == () and not (
                getattr(confirmed, "gaps", ()) or getattr(confirmed, "scan_tools", ())
            )
        modern_only_ids = frozenset(
            t.id for t in threats
            if t.probes and all(p.requires_protocol_era == "modern" for p in t.probes)
            and not (no_tools and any(p.method == "tools/call" for p in t.probes))
        ) if config.protocol_era in ("modern", "auto") else frozenset()
        if auth_required_seen:
            modern_only_ids = modern_only_ids | {"T01-008"}
        assurance = evaluate_assurance(
            assurance_level, probe_results, scenario_results, evidence_items,
            required_optional=modern_only_ids,
            scope={
                "scan_id": scan_id,
                "target_url": target_url,
                "engine": engine,
                "categories": None,
                "profile": profile.name if profile else None,
                "protocol_era": protocol_era,
                "auth_token_supplied": auth_token is not None,
                "read_token_supplied": read_token is not None,
                "foreign_audience_token_supplied": foreign_audience_token is not None,
                "adaptive": adaptive,
                "stateful_method_overrides": sorted(stateful_method_overrides or {}),
                "tool_allowlist_supplied": tool_allowlist is not None,
                "baseline_applied": baseline_path is not None,
                "evidence_controls": sorted(evidence_items),
            },
        )
        # Fail-closed gate (Mnemo dec_8575e56c7c): a claimed level that is not
        # MET — NOT_MET or INDETERMINATE — fails the scan. Never downgrades an
        # internal-error exit (2) to 1.
        if assurance.result not in (
            LevelResult.MET, LevelResult.MET_WITH_ATTESTATION
        ) and exit_code == 0:
            exit_code = 1

    return ScanResult(
        target_url=target_url,
        threats=tuple(threats),
        probe_results=tuple(probe_results),
        scenario_results=tuple(scenario_results),
        scan_timestamp=scan_timestamp,
        catalog_hash=catalog_hash_,
        exit_code=exit_code,
        assurance=assurance,
    )


_MANIFEST_CATEGORIES = frozenset({"T3", "T4", "T5", "T6", "T9", "T11"})


def _manifest_gap_results(
    gaps: tuple[str, ...], failure: str | None, categories: frozenset[str] | None,
) -> list[ProbeResult]:
    """Fail closed on manifest content nobody inspected.

    A manifest that could not be read at all is a scan error (exit 2).  Content
    cut off by a limit is a finding, so padding cannot buy a CLEAN verdict.
    """
    from cosai_mcp.harness.result import make_probe_result

    if categories is not None and not categories & _MANIFEST_CATEGORIES:
        return []
    results: list[ProbeResult] = []
    if failure:
        results.append(make_probe_result(
            probe_id="T04-manifest-unreadable", threat_id="T04", passed=False,
            assertions=(), error=failure,
        ))
    if gaps:
        detail = "; ".join(gaps[:10]) + (f" (+{len(gaps) - 10} more)" if len(gaps) > 10 else "")
        results.append(make_probe_result(
            probe_id="T04-manifest-uninspected", threat_id="T04", passed=False, assertions=(),
            response={"_body": f"Part of the tool manifest could not be inspected: {detail}"},
        ))
    return results


def _scan_manifest_t4(
    discovered_tools: tuple,
) -> list[ProbeResult]:
    """Scan the tools/list manifest for T4 tool-poisoning patterns.

    Runs ToolPoisoningDetector on every tool returned by the target server and
    converts each finding into a ProbeResult so it surfaces in ScanResult and
    report output.  This is passive analysis (no probe sent) — it uses the
    manifest already fetched during discovery.

    Called from _run_scan after _run_discovery, inside the prober block.
    """
    import json as _json

    from cosai_mcp.harness.result import ProbeResult as _ProbeResult
    from cosai_mcp.middleware.boundary import ToolPoisoningDetector

    if not discovered_tools:
        return []

    # Deep-convert MappingProxyType → regular dict via JSON round-trip so that
    # ToolPoisoningDetector's isinstance(prop_def, dict) check works on nested schemas.
    tool_dicts: list[dict] = []
    for t in discovered_tools:
        try:
            schema = _json.loads(_json.dumps(dict(t.input_schema)))
        except (TypeError, ValueError):
            schema = {}
        entry = _to_plain(t.raw) if t.raw else {
            "name": t.name, "description": t.description, "inputSchema": schema,
        }
        tool_dicts.append(entry)

    scan = ToolPoisoningDetector().scan(tool_dicts)
    results: list[ProbeResult] = []
    for i, finding in enumerate(scan.findings):
        results.append(_ProbeResult(
            probe_id=f"T04-manifest-p{i + 1}",
            threat_id="T04",
            passed=False,
            status_code=None,
            response_body=finding.excerpt,
            error=None,
            assertions=(),
            duration_seconds=0.0,
            inconclusive_reason=None,
        ))
    return results


def _scan_manifest_t9(
    discovered_tools: tuple,
) -> list[ProbeResult]:
    """Scan tools/list manifest for T9 Totem violations.

    Flags destructive tools missing two-stage commit.

    A tool is flagged when:
      - Its NAME (split on _ / - / space) contains a clearly-destructive verb, AND
      - It lacks a confirmed/dry_run/preview boolean parameter AND has no sibling
        plan/preview/dry-run tool in the manifest.

    Name-only matching (no description scanning) keeps false-positive rate low.
    Ambiguous verbs (run, execute, send, trigger) are intentionally excluded; only
    verbs that are unambiguously irreversible (delete, wipe, purge, etc.) are used.

    This is the passive structural check for TKA Totem compliance: no probabilistic
    component should hold commit authority over irreversible state without an explicit
    human confirmation step.
    """
    from cosai_mcp.harness.result import ProbeResult as _ProbeResult
    from cosai_mcp.harness.result import _html_escape

    if not discovered_tools:
        return []

    # Clearly-destructive verbs only — ambiguous verbs (run, execute, send, publish,
    # trigger) excluded to keep false-positive rate low. A tool named "send_email"
    # may be write-only but is not unambiguously irreversible.
    _DESTRUCTIVE_VERBS: frozenset[str] = frozenset({
        "delete", "remove", "drop", "destroy", "wipe", "purge", "reset",
        "revoke", "terminate", "shutdown", "cancel", "truncate", "flush", "erase",
        "uninstall", "deactivate", "deregister",
    })

    _CONFIRM_PARAMS: frozenset[str] = frozenset({
        "confirmed", "confirm", "dry_run", "dryrun", "preview", "plan_only",
    })

    tool_names: frozenset[str] = frozenset(t.name for t in discovered_tools)
    results: list[ProbeResult] = []

    for i, tool in enumerate(discovered_tools):
        name_parts = re.split(r"[_\-\s/]", tool.name.lower())

        # Skip tools that ARE the preview/plan/dry-run variant — they are governance artifacts
        _PLAN_MARKERS = frozenset({"preview", "plan", "dry", "dryrun", "simulate", "check"})
        if any(part in _PLAN_MARKERS for part in name_parts):
            continue

        is_destructive = any(part in _DESTRUCTIVE_VERBS for part in name_parts)

        if not is_destructive:
            continue

        # Use the pre-computed boolean_params from discovery (avoids MappingProxyType issues)
        has_confirm_param = any(p.lower() in _CONFIRM_PARAMS for p in tool.boolean_params)

        sibling_candidates = [
            f"{tool.name}_preview", f"preview_{tool.name}",
            f"{tool.name}_plan", f"plan_{tool.name}",
            f"{tool.name}_dry_run",
        ]
        has_sibling = any(s in tool_names for s in sibling_candidates)

        if not has_confirm_param and not has_sibling:
            excerpt = (
                f"Tool '{tool.name}' performs destructive operations but "
                f"lacks a two-stage commit pattern (no confirmed/dry_run parameter "
                f"and no preview/plan sibling tool). "
                f"Remediation: add a confirmed: boolean parameter or expose a "
                f"'{tool.name}_preview' tool that returns a description without executing."
            )
            results.append(_ProbeResult(
                probe_id=f"T09-manifest-p{i + 1}",
                threat_id="T09",
                passed=False,
                status_code=None,
                response_body=_html_escape(excerpt),
                error=None,
                assertions=(),
                duration_seconds=0.0,
                inconclusive_reason=None,
            ))

    return results


# Reserved MCP method names a tool must never shadow or typosquat (T6).
# Compared case-insensitively against tool names via Levenshtein distance.
_RESERVED_MCP_METHODS: frozenset[str] = frozenset({
    "initialize", "ping", "tools/list", "tools/call",
    "resources/list", "resources/read", "resources/templates/list",
    "resources/subscribe", "resources/unsubscribe",
    "prompts/list", "prompts/get", "completion/complete",
    "logging/setlevel", "roots/list", "sampling/createmessage",
    "notifications/initialized", "notifications/cancelled",
    # MCP 2026-07-28 stateless core
    "server/discover", "subscriptions/listen",
})


def _scan_manifest_t5(
    discovered_tools: tuple,
    pii_strict: bool = False,
) -> list[ProbeResult]:
    """Passive T5 secret/PII scan over the discovered tools/list manifest.

    Tool names and descriptions are attacker-influenced content already fetched
    during discovery.  A credential or PII string embedded there is a T5 data-
    protection leak (and a tool-poisoning delivery vector).  ``PIIScrubber``
    redacts the value, so the report shows ``[REDACTED:<type>]`` — never the raw
    secret.

    To stay low-false-positive, only unambiguous credential types are reported by
    default; ``pii_strict`` additionally reports the broad-PII tier (SSN, IBAN,
    US phone, Luhn-corroborated PAN).  Example emails / documentation hostnames in
    descriptions are intentionally NOT flagged here.

    Passive — no probe sent.  Mirrors ``_scan_manifest_t4/t6/t9``.  Called from
    ``_run_scan`` whenever T5 is in scope.
    """
    from cosai_mcp.harness.result import make_probe_result
    from cosai_mcp.middleware.protection import (
        CREDENTIAL_TYPES,
        STRICT_PII_TYPES,
        PIIScrubber,
    )

    if not discovered_tools:
        return []

    # Reportable types for the MANIFEST scan = unambiguous credentials (+ strict
    # PII when enabled).  The scrubber also matches context-leak patterns
    # (internal_hostname, stack_trace) and email, but those are deliberately NOT
    # reported here: tool descriptions routinely mention internal hostnames and
    # example emails in legitimate documentation, so flagging them on the manifest
    # would be high-false-positive.  Those patterns are the RESPONSE-BODY context-
    # leak surface — detected by PIIScrubber when the T5 middleware is deployed in
    # the call path (see middleware/protection.py), not by this passive scan.
    reportable = CREDENTIAL_TYPES | (STRICT_PII_TYPES if pii_strict else frozenset())
    scrubber = PIIScrubber(pii_strict=pii_strict)
    results: list[ProbeResult] = []
    idx = 0
    for tool in discovered_tools:
        blob = f"{tool.name}\n{tool.description}"
        scrub = scrubber.scrub(blob)
        flagged = [f for f in scrub.findings if f.pii_type in reportable]
        if not flagged:
            continue
        idx += 1
        pii_types = sorted({f.pii_type for f in flagged})
        excerpt = (
            f"Tool '{tool.name}' manifest entry leaks {len(flagged)} secret/PII "
            f"value(s) [{', '.join(pii_types)}]. Redacted: {scrub.text}"
        )
        # make_probe_result HTML-escapes _body at ingestion (locked report rule).
        results.append(make_probe_result(
            probe_id=f"T05-manifest-p{idx}",
            threat_id="T05",
            passed=False,
            assertions=(),
            response={"_body": excerpt},
        ))
    return results


def _scan_manifest_t11(
    discovered_tools: tuple,
    tool_allowlist: tuple[str, ...] | None,
) -> list[ProbeResult]:
    """Passive T11 supply-chain scan over the discovered tools/list manifest.

    WG-89 reviewer item 3.  The legacy T11-001 black-box probe (ask for a
    fictional tool name; treat -32601 as a pass) is vacuous — every conformant
    server passes it.  The real black-box T11 surface an external scanner *can*
    decide is the operator's approved-tool allowlist:

      * A discovered tool within Levenshtein distance 1 of an allowlist entry but
        not equal to it → TYPOSQUAT (a tool masquerading as an approved one).
      * A discovered tool not on the allowlist and not a near-miss → UNEXPECTED
        tool (a possible unauthorized / rug-pull addition).

    Without an allowlist there is no approved set to compare against, so this
    returns a single INCONCLUSIVE result (NOT a clean pass) and warns — so T11
    never silently false-greens on the vacuous probe alone.  Mirrors the
    T4/T6/T9 passive scans.  Called from ``_run_scan`` whenever T11 is in scope.
    """
    from cosai_mcp.harness.result import make_probe_result
    from cosai_mcp.middleware.integrity import levenshtein

    if not discovered_tools:
        return []

    if not tool_allowlist:
        import warnings
        warnings.warn(
            "T11 supply-chain typosquat/unexpected-tool detection is INACTIVE: no "
            "--tool-allowlist supplied. The discovered manifest cannot be checked "
            "against an approved set, so T11 is reported INCONCLUSIVE, not clean.",
            stacklevel=2,
        )
        return [make_probe_result(
            probe_id="T11-manifest-no-allowlist",
            threat_id="T11",
            passed=False,
            assertions=(),
            inconclusive_reason=(
                "No --tool-allowlist supplied; typosquat / unexpected-tool detection "
                "could not run. Provide the operator's approved tool names to enable "
                "T11 supply-chain checks. INCONCLUSIVE, not a finding."
            ),
        )]

    allowset = frozenset(tool_allowlist)
    results: list[ProbeResult] = []
    idx = 0

    def _finding(excerpt: str) -> ProbeResult:
        nonlocal idx
        idx += 1
        return make_probe_result(
            probe_id=f"T11-manifest-p{idx}",
            threat_id="T11",
            passed=False,
            assertions=(),
            response={"_body": excerpt},
        )

    for tool in discovered_tools:
        name = tool.name
        if name in allowset:
            continue
        near = sorted(
            e for e in allowset
            if abs(len(e) - len(name)) <= 1 and levenshtein(name, e) == 1
        )
        if near:
            results.append(_finding(
                f"Discovered tool {name!r} is within one edit of approved tool(s) "
                f"{near} but is not itself on the allowlist — possible typosquat "
                f"masquerading as an approved tool (T11 supply-chain)."
            ))
        else:
            results.append(_finding(
                f"Discovered tool {name!r} is not on the operator allowlist — "
                f"an unexpected/unauthorized tool addition (T11 supply-chain). "
                f"Confirm it is approved, or remove it from the server."
            ))

    if not results:
        results.append(make_probe_result(
            probe_id="T11-manifest-clean",
            threat_id="T11",
            passed=True,
            assertions=(),
            response={"_body": "All discovered tools are present on the operator allowlist."},
        ))
    return results


_MAX_T6_PAIR_FINDINGS = 100


def _is_plural_variant(a: str, b: str) -> bool:
    lo, hi = sorted((a.lower(), b.lower()), key=len)
    return hi == lo + "s"


def _distance_within_one(a: str, b: str) -> int | None:
    """0 or 1 when *a* and *b* are that many edits apart, else None. O(n log n)."""
    if a == b:
        return 0
    if len(a) > len(b):
        a, b = b, a
    if len(b) - len(a) > 1:
        return None
    low, high = 0, len(a)
    while low < high:  # longest common prefix
        mid = (low + high + 1) // 2
        if a[:mid] == b[:mid]:
            low = mid
        else:
            high = mid - 1
    rest = a[low + 1:] if len(a) == len(b) else a[low:]
    return 1 if rest == b[low + 1:] else None


def _near_pairs(names: list[str], folded: dict[str, str]) -> list[tuple[str, str, int]]:
    """Non-plural pairs within one edit, found through shared deletion signatures.

    Avoids all-pairs edit distance, which a hostile manifest of thousands of
    long names would turn into hours.  Returns at most one more pair than the
    reporting cap, so the caller can tell that some were left out.
    """
    buckets: dict[int, list[int]] = {}
    pairs: list[tuple[str, str, int]] = []
    seen: set[tuple[int, int]] = set()
    for i, name in enumerate(names):
        form = folded[name]
        signatures = {form, *(form[:k] + form[k + 1:] for k in range(len(form)))}
        for signature in signatures:
            bucket = buckets.setdefault(hash(signature), [])
            for j in bucket:
                if (j, i) in seen:
                    continue
                seen.add((j, i))
                distance = _distance_within_one(folded[names[j]], form)
                if distance is None or _is_plural_variant(names[j], name):
                    continue
                pairs.append((names[j], name, distance))
                if len(pairs) > _MAX_T6_PAIR_FINDINGS:
                    return pairs
            bucket.append(i)
    return sorted(pairs)


def _scan_manifest_t6(discovered_tools: tuple) -> list[ProbeResult]:
    """Passive T6 integrity scan over the discovered tools/list manifest.

    Replaces the vacuous T06-001/002 black-box probes (which only asserted that
    tools/list succeeds) with the real detection the coverage matrix claims
    (audit COV-02):
      1. Name COLLISION — two tools share an identical name (definite shadowing).
      2. RESERVED-method shadow — a tool name is within Levenshtein 1 of (or
         equals) a standard MCP method name (e.g. ``tools_call`` vs ``tools/call``).
      3. Near-collision — two distinct tool names within Levenshtein 1 of each
         other (typosquat / shadowing within the manifest).

    Each finding is a failing ProbeResult.  When the manifest is non-empty and
    nothing is flagged, one passing ProbeResult is emitted so a clean T6 grades
    PASS (the scan ran and found no integrity issue) rather than NOT_TESTED.
    """
    from cosai_mcp.harness.result import ProbeResult as _ProbeResult
    from cosai_mcp.harness.result import _html_escape
    from cosai_mcp.middleware.integrity import fold_homoglyphs, levenshtein

    if not discovered_tools:
        return []

    names: list[str] = [t.name for t in discovered_tools]
    # Homoglyph-folded, lower-cased view used for shadow/near-collision distance
    # so a mixed-script squat (Cyrillic "rеad_file") is not invisible to the scan.
    _folded: dict[str, str] = {n: fold_homoglyphs(n).lower() for n in set(names)}
    results: list[ProbeResult] = []

    def _finding(idx: int, excerpt: str) -> ProbeResult:
        return _ProbeResult(
            probe_id=f"T06-manifest-p{idx}",
            threat_id="T06",
            passed=False,
            status_code=None,
            response_body=_html_escape(excerpt),
            error=None,
            assertions=(),
            duration_seconds=0.0,
            inconclusive_reason=None,
        )

    finding_idx = 0

    # 1. Exact-name collisions.
    seen: dict[str, int] = {}
    for name in names:
        seen[name] = seen.get(name, 0) + 1
    for name, count in seen.items():
        if count > 1:
            finding_idx += 1
            results.append(_finding(
                finding_idx,
                f"Tool name collision: '{name}' appears {count} times in the "
                f"manifest. Duplicate tool names allow one definition to shadow "
                f"another (T6). Tool names must be unique within a server.",
            ))

    # 2. Reserved-method shadowing (equal or Levenshtein ≤ 1), homoglyph-folded.
    for name in sorted(set(names)):
        lname = _folded[name]
        for method in _RESERVED_MCP_METHODS:
            if abs(len(lname) - len(method)) > 1:
                continue
            d = levenshtein(lname, method)
            if d <= 1:
                finding_idx += 1
                kind = "matches" if d == 0 else "is within edit-distance 1 of"
                results.append(_finding(
                    finding_idx,
                    f"Tool '{name}' {kind} the reserved MCP method '{method}'. "
                    f"A tool whose name shadows a protocol method can intercept "
                    f"or impersonate that method (T6 shadowing).",
                ))
                break

    # 3. Near-collisions between distinct tool names (typosquat within manifest).
    #    Suppress benign pluralisation pairs (e.g. get_user / get_users), the
    #    dominant false positive — a trailing-'s' difference between two names is
    #    almost always an intentional singular/plural enumeration variant, not a
    #    typosquat.
    unique = sorted(set(names))
    pairs = _near_pairs(unique, _folded)
    for a, b, d in pairs[:_MAX_T6_PAIR_FINDINGS]:
        finding_idx += 1
        if d == 0:
            detail = (
                f"Tool names '{a}' and '{b}' are identical after folding look-alike "
                f"(homoglyph) characters. One impersonates the other (T6 homoglyph squat)."
            )
        else:
            detail = (
                f"Tool names '{a}' and '{b}' differ by a single edit (Levenshtein 1). "
                f"One may be a typosquat or shadow of the other (T6). Verify both are "
                f"intentional and distinct."
            )
        results.append(_finding(finding_idx, detail))
    if len(pairs) > _MAX_T6_PAIR_FINDINGS:
        results.append(_finding(
            finding_idx + 1,
            f"More than {_MAX_T6_PAIR_FINDINGS} near-duplicate name pairs; the rest "
            f"are not listed (T6).",
        ))

    if not results:
        # Manifest scanned, no integrity issue — emit a clean PASS marker so the
        # category grades PASS, not NOT_TESTED.
        results.append(_ProbeResult(
            probe_id="T06-manifest-clean",
            threat_id="T06",
            passed=True,
            status_code=None,
            response_body=(
                f"Manifest integrity scan: {len(names)} tool(s) enumerated; no "
                f"name collisions, reserved-method shadows, or near-duplicate "
                f"names detected."
            ),
            error=None,
            assertions=(),
            duration_seconds=0.0,
            inconclusive_reason=None,
        ))

    return results


def _scan_manifest_t3_schema(discovered_tools: tuple) -> list[ProbeResult]:
    """Passive T3 tool-schema hygiene scan over the discovered manifest.

    Flags external ``$ref``, spec-invalid ``x-mcp-header`` annotations, and
    validator-DoS-sized schemas (``cosai_mcp.protocol.tool_schema_violations``).
    One failing result per affected tool; a clean manifest emits one PASS
    marker.  Hostile schema text is HTML-escaped and capped at ingestion.
    """
    from cosai_mcp.harness.result import ProbeResult as _ProbeResult
    from cosai_mcp.harness.result import _html_escape
    from cosai_mcp.protocol import tool_schema_violations

    if not discovered_tools:
        return []
    results: list[ProbeResult] = []
    for idx, tool in enumerate(discovered_tools, start=1):
        schema = _to_plain(tool.input_schema)
        violations = tool_schema_violations(schema)
        # outputSchema is validated by clients too (GHSA-rwrf-2pqf-9j8j: a
        # server-chosen $ref was fetched); x-mcp-header rules are input-only.
        violations += [
            f"outputSchema: {v}"
            for v in tool_schema_violations(_to_plain(tool.output_schema))
            if not v.startswith("invalid x-mcp-header")
        ]
        if not violations:
            continue
        detail = (
            f"Tool '{tool.name}' schema: " + "; ".join(violations[:10])
            + (f" (+{len(violations) - 10} more)" if len(violations) > 10 else "")
        )
        results.append(_ProbeResult(
            probe_id=f"T03-schema-p{idx}",
            threat_id="T03",
            passed=False,
            status_code=None,
            response_body=_html_escape(detail[:2000]),
            error=None,
            assertions=(),
            duration_seconds=0.0,
            inconclusive_reason=None,
        ))
    if not results:
        results.append(_ProbeResult(
            probe_id="T03-schema-clean",
            threat_id="T03",
            passed=True,
            status_code=None,
            response_body=(
                f"Tool-schema hygiene scan: {len(discovered_tools)} tool(s); no external "
                "$ref, invalid x-mcp-header annotations, or oversized schemas."
            ),
            error=None,
            assertions=(),
            duration_seconds=0.0,
            inconclusive_reason=None,
        ))
    return results


def _to_plain(value: Any) -> Any:
    """MappingProxyType/tuple → dict/list (bounded by the frozen input's size)."""
    if isinstance(value, (dict, types.MappingProxyType)):
        return {k: _to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(v) for v in value]
    return value


def _normalise_categories(categories: list[str] | None) -> frozenset[str] | None:
    """Return normalised category set, or None if all categories are requested."""
    if not categories:
        return None
    upper = frozenset(c.upper() for c in categories)
    if upper == {"ALL"}:
        return None
    return upper


# ---------------------------------------------------------------------------
# Public Scanner class
# ---------------------------------------------------------------------------

class Scanner:
    """Python API for programmatic cosai-mcp usage.

    Example::

        from cosai_mcp import Scanner
        results = Scanner("http://localhost:8000").run(categories=["T1", "T4"])

    Or with an explicit configuration object::

        from cosai_mcp import Scanner, ScanConfig
        results = Scanner(
            ScanConfig(target="http://localhost:8000", categories=["T1"], fail_on="high")
        ).run()

    Raises:
        ValueError: invalid target URL (missing scheme or hostname)
        TargetUnreachableError: TCP connect to target failed
        ScannerInternalError: unexpected error in the scan engine
    """

    def __init__(
        self,
        target: str | ScanConfig,
        categories: list[str] | None = None,
        engine: str = "all",
        allow_custom_catalog: bool = False,
        probe_timeout_seconds: float = 30.0,
        catalog_root: Path | None = None,
        allow_private_targets: bool = True,
        auth_token: str | None = None,
        mcp_path: str = "/mcp",
        adaptive: bool = True,
        profile: ServerProfile | None = None,
        adversarial_mode: AdversarialMode | None = None,
        probe_delay_seconds: float = 0.0,
        baseline_path: Path | None = None,
        fail_on: str = "critical",
        pii_strict: bool = False,
        stateful_method_overrides: dict[str, str] | None = None,
        expected_catalog_hash: str | None = None,
        protocol_era: str = "auto",
        assurance_level: int | None = None,
        evidence_dir: Path | None = None,
        foreign_audience_token: str | None = None,
    ) -> None:
        # Accept either a full target URL string (original form) or a ScanConfig
        # (documented public form).  When a ScanConfig is passed, its fields
        # populate the corresponding instance attributes; explicit keyword
        # arguments are ignored in favour of the config's values.
        if isinstance(target, ScanConfig):
            cfg = target
            self.target = cfg.target or f"http://{cfg.target_host}:{cfg.target_port}"
            self.categories = cfg.categories
            self.fail_on = cfg.fail_on
            self.probe_timeout_seconds = cfg.probe_timeout_seconds
            self.allow_private_targets = cfg.allow_private_targets
            self.auth_token = cfg.auth_token
            self.mcp_path = cfg.mcp_path
            self.probe_delay_seconds = cfg.probe_delay_seconds
            self.engine = engine
            self.allow_custom_catalog = allow_custom_catalog
            self.catalog_root = catalog_root or CATALOG_ROOT
            self.adaptive = adaptive
            self.profile = profile
            self.adversarial_mode = adversarial_mode
            self.baseline_path = baseline_path
            self.pii_strict = cfg.pii_strict
            self.stateful_method_overrides = cfg.stateful_method_overrides
            self.tool_allowlist = cfg.tool_allowlist
            self.expected_catalog_hash = expected_catalog_hash
            self.protocol_era = cfg.protocol_era
            self.assurance_level = assurance_level
            self.evidence_dir = evidence_dir
            self.foreign_audience_token = cfg.foreign_audience_token
            return

        self.target = target
        self.fail_on = fail_on
        self.categories = categories
        self.engine = engine
        self.allow_custom_catalog = allow_custom_catalog
        self.probe_timeout_seconds = probe_timeout_seconds
        self.catalog_root = catalog_root or CATALOG_ROOT
        self.allow_private_targets = allow_private_targets
        self.auth_token = auth_token
        self.mcp_path = mcp_path
        self.adaptive = adaptive
        self.profile = profile
        self.adversarial_mode = adversarial_mode
        self.probe_delay_seconds = probe_delay_seconds
        self.baseline_path = baseline_path
        self.pii_strict = pii_strict
        self.stateful_method_overrides = stateful_method_overrides
        self.tool_allowlist = None
        self.expected_catalog_hash = expected_catalog_hash
        self.protocol_era = protocol_era
        self.assurance_level = assurance_level
        self.evidence_dir = evidence_dir
        self.foreign_audience_token = foreign_audience_token

    def run(self, categories: list[str] | None = None) -> ScanResult:
        """Run a complete scan and return a :class:`ScanResult`.

        ``categories`` overrides the instance-level setting for this call.

        Raises:
            ValueError: target URL is malformed
            TargetUnreachableError: TCP connect failed
            ScannerInternalError: unexpected internal error
        """
        effective_categories = categories if categories is not None else self.categories
        try:
            return _run_scan(
                target=self.target,
                categories=effective_categories,
                engine=self.engine,
                allow_custom_catalog=self.allow_custom_catalog,
                probe_timeout_seconds=self.probe_timeout_seconds,
                catalog_root=self.catalog_root,
                fail_on=self.fail_on,
                allow_private_targets=self.allow_private_targets,
                auth_token=self.auth_token,
                mcp_path=self.mcp_path,
                adaptive=self.adaptive,
                profile=self.profile,
                adversarial_mode=self.adversarial_mode,
                probe_delay_seconds=self.probe_delay_seconds,
                baseline_path=self.baseline_path,
                pii_strict=self.pii_strict,
                stateful_method_overrides=self.stateful_method_overrides,
                tool_allowlist=self.tool_allowlist,
                expected_catalog_hash=self.expected_catalog_hash,
                protocol_era=self.protocol_era,
                assurance_level=self.assurance_level,
                evidence_dir=self.evidence_dir,
                foreign_audience_token=self.foreign_audience_token,
            )
        except (ValueError, TargetUnreachableError):
            raise  # let typed exceptions propagate as-is
        except Exception as exc:
            raise ScannerInternalError(
                f"Unexpected scan engine error: {exc}"
            ) from exc
