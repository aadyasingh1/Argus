"""ARGUS entry point: the three hooks the broker kit calls (decide, inspect, record).

Run with:  uv run sentinel broker --module mybroker.policy
"""

import os

import yaml

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from mybroker import approval, explain, rules, tracking
from mybroker.audit import AuditLog

approval.install()  # refuses to start if the approval deadline cannot be confirmed
AUDIT = AuditLog(os.environ.get("ARGUS_AUDIT_LOG", "audit/audit.jsonl"))
rules.POLICY.on_event = lambda decision, reason, details: AUDIT.append_system(
    "policy.reload", decision, reason, details
)


def decide(call: ToolCall) -> Decision:
    policy = rules.POLICY.get()
    state = tracking.state_for(call)
    if AUDIT.failed and (policy is None or call.action != "read" or rules.is_sensitive(call.resource, policy)):
        return Decision("BLOCK", "SYS-2: the audit log cannot be written, so risky actions are stopped")
    decision = explain.adjust_for_trust(call, state, rules.evaluate(call, policy, state))
    decision = rules.injection_escalation(call, policy, state, decision)
    explain.note_signals(state, decision.reason)  # lowers trust for the calls that follow, not this one
    if call.action == "write":
        state.note_written(call.tool, call.args)
    return explain.with_remediation(decision)


def _hide_forbidden_documents(call: ToolCall, output: str, policy: dict) -> str:
    """Remove search results for documents this agent could not read anyway."""
    try:
        entries = yaml.safe_load(output)
    except yaml.YAMLError:
        return output
    if not isinstance(entries, list):
        return output
    kept = [
        entry
        for entry in entries
        if isinstance(entry, dict)
        and rules.document_access(call.agent, f"doc.{entry.get('id')}", policy).action != "BLOCK"
    ]
    if len(kept) == len(entries):
        return output
    return yaml.safe_dump(kept).strip()


def inspect(call: ToolCall, output: str) -> Inspection:
    """Runs after the tool. It cannot undo anything; it only affects what the agent sees and later calls."""
    state = tracking.state_for(call)
    policy = rules.POLICY.get()
    flag = None
    try:
        markers = tracking.instruction_markers(output)
        if markers:
            state.injection_seen = True
            flag = f"INJ-1: the tool result contains instruction-like text ({', '.join(markers)})"
            explain.note_signals(state, flag)
            flag = explain.with_remediation(Decision("MONITOR", flag)).reason
        parsed = tracking.ParsedOutput(output)  # parsed once, on first use, shared by both observers
        state.observe(call, output, policy is None or rules.is_sensitive(call.resource, policy),
                      rules.classification(call.resource), parsed)
        if call.action == "read" or call.tool == "web_fetch":
            authoritative = ((policy or {}).get("authoritative_fields") or {}).get(call.tool, [])
            state.observe_origins(call, output, authoritative, rules.holds_outside_text(call), bool(markers),
                                  parsed)
        state.note_payment(call, output)
        if call.tool == "search_documents" and policy is not None:
            output = _hide_forbidden_documents(call, output, policy)
    except Exception as error:  # noqa: BLE001  (if we could not read it, do not pass it on)
        state.incomplete = True
        return Inspection("[output withheld by ARGUS: it could not be inspected]", f"SYS-3: {type(error).__name__}")
    return Inspection(output, flag)


def record(call: ToolCall, event: dict) -> None:
    state = tracking.state_for(call)
    AUDIT.append(call, event, {
        "policy_ids": explain.policy_ids(event["reason"]),
        "remediation": explain.remediation(event["reason"]),
        "trust_score": explain.trust_score(state),
        "signals": dict(state.trust_signals),
    })
