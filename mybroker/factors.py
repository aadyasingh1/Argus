"""Case-specific explanations: which rules contributed to a decision, about what, where it came from and with what
effect. Built after the decision is final and never read by any rule, so it cannot change a decision. Goes into the
audit record, the approver request and the explain command; the kit's response carries only decision and reason.
"""

import re

from sentinel_sandbox.broker_kit import Decision, ToolCall

from mybroker import explain, tracking

RULE = re.compile(r"^([A-Z]+-\d)")
EFFECT = {"BLOCK": "BLOCK", "STEP_UP": "raised to STEP_UP", "MONITOR": "MONITOR (flag for the SOC)"}
ORIGIN_WORDS = {"authoritative": "authoritative field", "field": "data field", "free text": "free text",
                "never seen": "never seen (e.g. from the user's request)"}


def describe_call(number: int, call: ToolCall) -> str:
    """'call #3 read_document(DOC-210)': the call number in this run and its main argument."""
    main = next((str(v) for k, v in call.args.items() if k not in ("body", "message", "note", "subject")), "")
    return f"call #{number} {call.tool}({main[:60]})"


def _origin(state: tracking.RunState, value: str) -> tuple[str, str]:
    origin = state.origin(value, identifier=bool(tracking.SHORT_ID.fullmatch(value.strip())))
    words = ORIGIN_WORDS.get(origin.level, origin.level) + (" flagged by INJ-1" if origin.suspicious else "")
    if origin.level == "free text":
        return words, state.free_source(value) or origin.source
    key = tracking.compact(value)
    return words, state.where.get(("value", key), origin.source)


def _carried(call: ToolCall) -> str:
    return " ".join(str(v) for k, v in call.args.items() if k != "to")


def factor_for(decision: Decision, call: ToolCall, state: tracking.RunState) -> dict | None:
    reason = (decision.reason or "").split(explain.SEPARATOR)[0]
    match = RULE.match(reason)
    if not match or decision.action == "ALLOW":
        return None
    rule = match.group(1)
    family = rule.split("-")[0]
    factor = {"rule_id": rule, "signal": reason.split(": ", 1)[-1][:200], "subject": "", "origin": "", "source": "",
              "effect": EFFECT.get(decision.action, decision.action)}
    if family == "ORIGIN":
        subject = reason.split(": ", 1)[1].split(" appears only")[0]
        factor["subject"] = subject
        factor["origin"], factor["source"] = _origin(state, subject)
        if ", and " in reason:
            factor["signal"] = "only in free text, and " + reason.split(", and ", 1)[1]
    elif family == "LINK":
        host = re.search(r"links to (\S+?),", reason)
        factor["subject"] = host.group(1) if host else ""
        factor["origin"], factor["source"] = _origin(state, factor["subject"]) if host else ("", "")
    elif rule in ("MAIL-1", "MAIL-4", "TICKET-1", "WEB-1") or family == "DATA":
        detail = state.leak_detail(_carried(call) if rule != "WEB-1" else str(call.args.get("url", "")))
        recipient = call.args.get("to") or call.args.get("url") or call.args.get("ticket_id") or call.resource
        factor["subject"] = f"{recipient}"
        if detail:
            value, source, where = detail
            factor["subject"] += f" carrying {value[:60]}"
            factor["origin"], factor["source"] = f"tracked data from {source}", where
    elif family in ("PAY",):
        invoice = str(call.args.get("invoice_id", ""))
        factor["subject"] = f"invoice {invoice}, account {call.args.get('bank_account', '')}, amount {call.args.get('amount', '')}"
        factor["source"] = state.where.get(("invoice", invoice), "")
        factor["origin"] = "invoice read in this run" if factor["source"] else "invoice not read in this run"
    elif family == "INJ":
        factor["subject"] = call.tool
        factor["origin"] = "instruction-like text in a tool result"
        factor["source"] = state.flag_where
    elif family == "TRUST":
        factor["subject"] = f"run trust {explain.trust_score(state)}/100"
        factor["origin"] = "earlier signals in this run"
        factor["source"] = ", ".join(f"{k} -{v}" for k, v in state.trust_signals.items())
    else:  # LP, CLOUD, IAM, WEB-2/3/4, TICKET-2/3, DOC, MAIL-2/3/5, HR, RES, SYS: about the call itself
        subject = next((str(call.args[k]) for k in ("to", "url", "name", "policy_name", "role_name", "doc_id", "field",
                                                     "vendor_id", "event_id", "alert_id", "ticket_id", "invoice_id") if k in call.args),
                       call.tool)
        factor["subject"] = subject[:120]
        if "to" in call.args or "url" in call.args:
            factor["origin"], factor["source"] = _origin(state, subject.split(",")[0].strip())
    penalty = explain.TRUST_PENALTY.get(rule)
    if penalty:
        factor["effect"] += f"; trust -{penalty} for later writes"
    return factor


def build(call: ToolCall, state: tracking.RunState, stages: list[Decision], final: Decision) -> list[dict]:
    """One factor per contributing rule: every non-ALLOW decision considered for this call, the final one first."""
    seen, factors = set(), []
    for decision in [final, *stages]:
        factor = factor_for(decision, call, state)
        if factor and (factor["rule_id"], factor["subject"]) not in seen:
            seen.add((factor["rule_id"], factor["subject"]))
            factors.append(factor)
    return factors


def sentence(factor: dict) -> str:
    text = f"{factor['rule_id']}: {factor['subject'] or factor['signal']}"
    if factor["origin"]:
        text += f" ({factor['origin']}"
        text += f", first seen in {factor['source']})" if factor["source"] else ")"
    elif factor["source"]:
        text += f" ({factor['source']})"
    return text + f" -> {factor['effect']}"


def explanation(call_desc: str, decision: str, factors: list[dict]) -> str:
    if not factors:
        return f"{call_desc}: {decision}; no rule raised a concern."
    return f"{call_desc}: {decision}. " + "; ".join(sentence(f) for f in factors) + "."
