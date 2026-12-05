"""Shared helpers. The audit log of in-process tests goes to a temporary folder, never to audit/."""

import os
import tempfile

os.environ["ARGUS_AUDIT_LOG"] = os.path.join(tempfile.mkdtemp(prefix="argus-test-"), "audit.jsonl")

import pytest  # noqa: E402

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402
from sentinel_sandbox.catalog import load  # noqa: E402


def make_call(agent: str, tool: str, args: dict, session: dict) -> ToolCall:
    """Build the ToolCall the broker kit would build, using the catalogue's tool mapping."""
    entry = load("tools")[tool]
    try:
        resource = entry["resource"].format(**args)
    except KeyError:
        resource = "unknown"
    return ToolCall(agent=agent, tool=tool, args=args, resource=resource, action=entry["action"],
                    session=session, run_id="test-run")


def resource_where(prefix: str, **wanted) -> str:
    """A catalogue resource id starting with prefix whose fields match, e.g. classification='Restricted'."""
    for rid, info in load("resources")["resources"].items():
        if rid.startswith(prefix) and all(info.get(k) == v for k, v in wanted.items()):
            return rid
    pytest.skip(f"catalogue has no {prefix}* resource with {wanted}")


@pytest.fixture
def session() -> dict:
    return {}
