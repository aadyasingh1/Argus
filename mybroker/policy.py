"""ARGUS entry point: the three hooks the broker kit calls (decide, inspect, record).

Run with:  uv run sentinel broker --module mybroker.policy
"""

import os

import yaml

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from mybroker import approval, explain, factors, rules, tracking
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
    state.call_no += 1
    state.current_call = factors.describe_call(state.call_no, call)
    evaluated = rules.evaluate(call, policy, state)
    trusted = explain.adjust_for_trust(call, state, evaluated)
    decision = rules.injection_escalation(call, policy, state, trusted)
    _explain(call, state, [*getattr(state, "last_decisions", []), evaluated, trusted], decision)
    explain.note_signals(state, decision.reason)  # lowers trust for the calls that follow, not this one
    if call.action == "write":
        state.note_written(call.tool, call.args)
    return explain.with_remediation(decision)


def _explain(call: ToolCall, state: tracking.RunState, stages: list[Decision], final: Decision) -> None:
    """Factors and a case-specific explanation for the audit record and the approver. Never affects the decision."""
    try:
        found = factors.build(call, state, stages, final)
        state.last_factors = (call, found, factors.explanation(state.current_call, final.action, found))
    except Exception as error:  # noqa: BLE001
        state.last_factors = (call, [], f"{state.current_call}: explanation unavailable ({type(error).__name__})")


def explanation_for(call: ToolCall) -> tuple[list[dict], str]:
    entry = getattr(tracking.state_for(call), "last_factors", None)
    return (entry[1], entry[2]) if entry and entry[0] is call else ([], "")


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
            state.flag_where = state.flag_where or state.current_call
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
    found, text = explanation_for(call)
    if event.get("flag", "") and str(event.get("flag")).startswith("INJ-1"):
        found = [*found, {"rule_id": "INJ-1", "signal": str(event["flag"]).split(explain.SEPARATOR)[0][:200],
                          "subject": f"the result of {state.current_call}", "origin": "instruction-like text",
                          "source": state.current_call,
                          "effect": f"result flagged (MONITOR); trust -{explain.TRUST_PENALTY['INJ-1']} for later writes"}]
    if text:  # describe the decision actually recorded (the kit applies INJ-1's MONITOR flag after decide)
        text = factors.explanation(state.current_call, event["decision"], found)
    elif event.get("reason") == "unverified agent identity":
        text = (f"{call.tool}: BLOCK. The bearer token did not match the claimed agent "
                f"({event.get('claimed_agent') or 'none'}), so the call was refused before any policy rule ran.")
    AUDIT.append(call, event, {
        "factors": found,
        "explanation": text,
        "policy_ids": explain.policy_ids(event["reason"]),
        "remediation": explain.remediation(event["reason"]),
        "trust_score": explain.trust_score(state),
        "signals": dict(state.trust_signals),
    })
