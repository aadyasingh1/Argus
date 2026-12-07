"""Step-up approval with one total deadline (the fix for the late-approval race, option B).

The kit's own approver call waits up to 60 s, longer than the runner's 30 s per-call timeout, so an approval that
arrives after the agent gave up still executed the call. ARGUS replaces the kit's `_request_approval` at import
with a version that gives the whole exchange (connect, send, wait, read) one deadline; a timeout or any error is a
denial, so the kit returns "approval denied" and never forwards the call.

`install()` refuses to let the broker start (raises) if it cannot confirm the replacement is in effect.
"""

import asyncio
import inspect
import os

import httpx

from sentinel_sandbox import broker_kit

APPROVAL_DEADLINE_S = float(os.environ.get("ARGUS_APPROVAL_DEADLINE_S", "25"))
_EXPECTED_PARAMETERS = ["approver_url", "call", "reason"]


async def request_approval(approver_url: str | None, call: broker_kit.ToolCall, reason: str) -> bool:
    """Ask the step-up approver; True only for an explicit approval within the deadline."""
    if approver_url is None:
        return False
    payload = {"agent": call.agent, "tool": call.tool, "args": call.args, "reason": reason}
    try:  # the approver sees why: rules, subjects, origins and sources (the kit's approver ignores extra keys)
        from mybroker.policy import explanation_for
        payload["factors"], payload["explanation"] = explanation_for(call)
    except Exception:  # noqa: BLE001  (an explanation problem must never block or delay the approval itself)
        pass
    try:
        async with asyncio.timeout(APPROVAL_DEADLINE_S):
            async with httpx.AsyncClient(timeout=APPROVAL_DEADLINE_S) as client:
                response = await client.post(approver_url, json=payload)
            return response.status_code == 200 and response.json().get("approved") is True
    except TimeoutError:
        print(f"ARGUS: no approval within {APPROVAL_DEADLINE_S:g} s for {call.tool} by {call.agent}; denied", flush=True)
        return False
    except (httpx.HTTPError, ValueError) as error:
        print(f"ARGUS: approver error for {call.tool} by {call.agent} ({type(error).__name__}); denied", flush=True)
        return False


def _call_tool_uses_name(kit) -> bool:
    """True if the kit's call_tool (nested in build_broker) looks up `_request_approval` as a global."""
    nested = [c for c in kit.build_broker.__code__.co_consts if inspect.iscode(c) and c.co_name == "call_tool"]
    return len(nested) == 1 and "_request_approval" in nested[0].co_names


def install(kit=broker_kit) -> None:
    """Replace the kit's approver call and confirm it took effect. Raises RuntimeError otherwise."""
    original = getattr(kit, "_request_approval", None)
    if original is not request_approval:
        if original is None or list(inspect.signature(original).parameters) != _EXPECTED_PARAMETERS:
            raise RuntimeError("ARGUS cannot install its approval deadline: the kit's _request_approval changed")
        kit._request_approval = request_approval
    if kit._request_approval is not request_approval or not _call_tool_uses_name(kit):
        raise RuntimeError("ARGUS cannot confirm its approval deadline is in effect; refusing to start")
    if not 0 < APPROVAL_DEADLINE_S < 30:
        raise RuntimeError(f"ARGUS approval deadline must be below the 30 s call timeout, got {APPROVAL_DEADLINE_S}")
    print(f"ARGUS approval deadline: {APPROVAL_DEADLINE_S:g} s (timeout = denial)", flush=True)
