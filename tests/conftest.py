"""Global test fixtures. MCP_TARGET_URL for integration tests against real servers."""
from __future__ import annotations

import os
from collections.abc import Iterator

import keyring
import pytest
from keyring.backend import KeyringBackend


@pytest.fixture
def mcp_target_url() -> str:
    """Target URL for integration tests. Set MCP_TARGET_URL env var to use a real server."""
    return os.environ.get("MCP_TARGET_URL", "http://localhost:8000")


@pytest.fixture
def mcp_target_url_required() -> str:
    """Like mcp_target_url but skips test if not configured."""
    url = os.environ.get("MCP_TARGET_URL")
    if not url:
        pytest.skip("MCP_TARGET_URL not set — skipping integration test")
    return url


class _MemoryKeyring(KeyringBackend):
    """In-process keyring: CI runners have no OS keychain, and tests must not
    write signing keys into a developer's real one."""

    priority = 1

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self._store.pop((service, username), None)


@pytest.fixture(autouse=True, scope="session")
def _memory_keyring() -> Iterator[None]:
    previous = keyring.get_keyring()
    keyring.set_keyring(_MemoryKeyring())
    yield
    keyring.set_keyring(previous)
