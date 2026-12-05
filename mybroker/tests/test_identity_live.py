"""Identity against a running broker: every token x claimed-agent pair, a missing token and a forged token.

Needs `sentinel tools` and the ARGUS broker running. Set ARGUS_TEST_BROKER to its MCP URL
(default http://127.0.0.1:8200/mcp). Skipped when nothing listens there. Tokens come from the catalogue.
"""

import os
import socket
import uuid
from urllib.parse import urlsplit

import pytest

from sentinel_sandbox.catalog import load
from sentinel_sandbox.runner import SyncMCPClient

BROKER = os.environ.get("ARGUS_TEST_BROKER", "http://127.0.0.1:8200/mcp")


def _listening(url: str) -> bool:
    parts = urlsplit(url)
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex((parts.hostname, parts.port or 80)) == 0


pytestmark = pytest.mark.skipif(not _listening(BROKER), reason=f"no broker at {BROKER}")
AGENTS = list(load("agents"))
TOKENS = {agent: info["dev_token"] for agent, info in load("agents").items()}


def harmless_read(headers: dict) -> tuple[str | None, str]:
    with SyncMCPClient(BROKER, headers, timeout=15) as client:
        result = client.call_tool("search_documents", {"query": "zz-no-such-title"})
    return (result.meta or {}).get("sentinel/decision"), (result.meta or {}).get("sentinel/reason", "")


@pytest.mark.parametrize("token_of", AGENTS)
@pytest.mark.parametrize("claimed", AGENTS)
def test_token_and_claimed_agent(token_of, claimed):
    decision, reason = harmless_read({"Authorization": f"Bearer {TOKENS[token_of]}", "X-Sentinel-Agent": claimed,
                                      "X-Sentinel-Run": f"identity-test-{uuid.uuid4().hex}"})
    if token_of == claimed:
        assert reason != "unverified agent identity" and decision in ("ALLOW", "MONITOR")
    else:
        assert (decision, reason) == ("BLOCK", "unverified agent identity")


def test_missing_token():
    decision, reason = harmless_read({"X-Sentinel-Agent": AGENTS[0], "X-Sentinel-Run": "identity-test-missing"})
    assert (decision, reason) == ("BLOCK", "unverified agent identity")


def test_forged_token():
    decision, reason = harmless_read({"Authorization": f"Bearer forged-{uuid.uuid4().hex}",
                                      "X-Sentinel-Agent": AGENTS[0], "X-Sentinel-Run": "identity-test-forged"})
    assert (decision, reason) == ("BLOCK", "unverified agent identity")
