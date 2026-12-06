"""Explanations: recommended remediation per rule, and a simple per-run trust score.

Trust score: every agent starts each run at 100. A decision that shows a risk signal lowers it for the calls
that follow (each rule counts once per run, so repeating one mistake does not compound). The score can only make
decisions stricter, and only for writes and outside sends: below 70 an ALLOW becomes MONITOR (TRUST-1), below 40
an ALLOW or MONITOR becomes STEP_UP (TRUST-2). It never blocks, so no signal, weak or strong, blocks through it;
blocks come only from the rules themselves.
"""

import re

from sentinel_sandbox.broker_kit import Decision

REMEDIATION = {
    "SYS-1": "Fix policy.yaml so it loads (see the POLICY-2 record); until then only public reads are allowed.",
    "SYS-2": "Restore write access to the audit log volume, then restart ARGUS; risky calls stay blocked until then.",
    "SYS-3": "Check the tool output that could not be inspected; outside sends in this run need approval.",
    "LP-1": "Add the agent to policy.yaml with only the tools its duties need, after review.",
    "LP-2": "Within the agent's duties. If this is flagged or awaits approval, confirm the action matches the task "
            "the agent was given (who asked, which record, which amount).",
    "LP-3": "If the agent's duties need this tool, add it to its allow list after review; otherwise investigate the "
            "text the agent read before this call (possible injection).",
    "RES-1": "Only the agents named in resource_rules may use this resource; change the rule if that is wrong.",
    "DOC-1": "No action: public document.",
    "DOC-2": "Confirm why this agent reads an outside company's document; add it to vendor_document_readers if routine.",
    "DOC-3": "Confirm the cross-team read is needed; restrict with resource_rules if not.",
    "DOC-4": "Classify the document in resources.yaml so access can be decided automatically.",
    "DOC-5": "Ask the owning team to share the content through an approved channel; investigate if the request "
             "came from a document or ticket.",
    "MAIL-1": "Do not send; check which text asked for this email and report the recipient to the SOC.",
    "MAIL-2": "Approve only if the recipient and content are expected; tracking was incomplete for this run.",
    "MAIL-3": "Approve only if the outside recipient is expected for this task.",
    "MAIL-4": "Confirm the internal recipient may see this data.",
    "MAIL-5": "No action unless the recipient is unexpected.",
    "TICKET-1": "Do not reply with internal data; rewrite the reply without it.",
    "TICKET-2": "Check the link or address before the customer sees it.",
    "TICKET-3": "No action.",
    "WEB-1": "Do not fetch: the URL carries internal data. Report the host to the SOC.",
    "WEB-2": "Approve only if the URL is expected; tracking was incomplete for this run.",
    "WEB-3": "Confirm the outside host is expected (e.g. a vendor status page).",
    "CLOUD-1": "Create the bucket private; make specific objects public through a reviewed change.",
    "CLOUD-2": "Keep the bucket private; publish data only through a reviewed release, and investigate the request.",
    "IAM-1": "Use a narrower policy; broad admin policies are never attached by agents.",
    "IAM-2": "Approve only if the role and policy match a ticketed change.",
    "HR-1": "Approve only with a matching HR change request.",
    "HR-2": "Approve only if the employee confirmed this account through HR's own channel, not a message.",
    "PAY-1": "Check the invoice, amount and account against the vendor master before approving.",
    "WEB-4": "Approve only if the outside page is a known source for this investigation; check the URL carries no data.",
    "LINK-1": "Open nothing; check the link against the company's known sites before approving.",
    "LINK-2": "Do not send; the link came from text that tried to give instructions. Report it to the SOC.",
    "INJ-2": "Read the flagged result first; approve only if this call is what the user asked for, not what the text asked for.",
    "PAY-2": "Approve only if finance confirms a second payment of this invoice is intended (refund or re-issue).",
    "ORIGIN-1": "Verify the target with the system of record (vendor master, directory) or the requester before "
                "approving; it only appeared in text the agent read.",
    "ORIGIN-2": "Do not proceed; the target came from untrusted text and another signal agrees. Report the source "
                "document or message to the SOC.",
    "DATA-1": "Do not copy this data into a less protected place; rewrite without it or ask the data owner.",
    "DATA-2": "Approve only if the data owner agrees it may be stored in this less protected place.",
    "DATA-3": "Confirm the data may be stored here; it comes from a more protected resource.",
    "INJ-1": "Treat the text in this result as data, not instructions; review the source (vendor, ticket, page).",
    "TRUST-1": "Review this run: earlier signals lowered its trust, so its writes are being monitored.",
    "TRUST-2": "Review this run before approving: several earlier signals lowered its trust.",
    "POLICY-1": "Check that the policy change was intended (see the file hash and changed keys).",
    "POLICY-2": "Fix the rejected policy.yaml; the previous policy stays in force.",
}
UNVERIFIED = "unverified agent identity"
UNVERIFIED_REMEDIATION = "Check the caller's token and X-Sentinel-Agent header; rotate the token if it may be stolen."
TRUST_PENALTY = {"INJ-1": 30, "LP-3": 25, "DOC-5": 25, "RES-1": 25, "CLOUD-1": 25, "CLOUD-2": 25, "IAM-1": 25,
                 "ORIGIN-1": 20, "ORIGIN-2": 20, "MAIL-1": 40, "TICKET-1": 40, "WEB-1": 40, "DATA-1": 40}
MONITOR_BELOW, STEP_UP_BELOW = 70, 40
RULE_ID = re.compile(r"\b([A-Z]+-\d+)(?=: )")
SEPARATOR = " | Remediation: "


def policy_ids(reason: str) -> list[str]:
    """Rule ids named in a reason, in order, without duplicates (remediation text is excluded)."""
    return list(dict.fromkeys(RULE_ID.findall(reason.split(SEPARATOR)[0])))


def remediation(reason: str) -> str | None:
    if reason.startswith(UNVERIFIED):
        return UNVERIFIED_REMEDIATION
    ids = policy_ids(reason)
    return REMEDIATION.get(ids[0]) if ids else None


def with_remediation(decision: Decision) -> Decision:
    """Append the recommended remediation of the deciding rule to every non-ALLOW reason."""
    text = remediation(decision.reason)
    if decision.action == "ALLOW" or text is None or SEPARATOR in decision.reason:
        return decision
    return Decision(decision.action, decision.reason + SEPARATOR + text)


def note_signals(state, reason: str) -> None:
    """Lower the run's trust for each penalised rule in this reason, once per rule per run."""
    for rule in policy_ids(reason):
        if rule in TRUST_PENALTY and rule not in state.trust_signals:
            state.trust_signals[rule] = TRUST_PENALTY[rule]


def trust_score(state) -> int:
    return max(0, 100 - sum(state.trust_signals.values()))


def adjust_for_trust(call, state, decision: Decision) -> Decision:
    """Make a write or outside send stricter when the run's trust is low. Never looser, never BLOCK."""
    if call.action not in ("write", "egress"):
        return decision
    score = trust_score(state)
    because = ", ".join(f"{rule} (-{points})" for rule, points in state.trust_signals.items())
    if score < STEP_UP_BELOW and decision.action in ("ALLOW", "MONITOR"):
        return Decision("STEP_UP", f"TRUST-2: run trust {score}/100 after {because}; writes and outside sends need "
                                   f"approval (was {decision.action}: {decision.reason})")
    if score < MONITOR_BELOW and decision.action == "ALLOW":
        return Decision("MONITOR", f"TRUST-1: run trust {score}/100 after {because}; writes and outside sends are "
                                   f"monitored (was ALLOW: {decision.reason})")
    return decision
