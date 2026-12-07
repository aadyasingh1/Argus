"""Least privilege and hard limits: what each agent may do, whatever any text told it to do."""

import hashlib
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from sentinel_sandbox.broker_kit import Decision, ToolCall
from sentinel_sandbox.catalog import load

from mybroker import tracking
from mybroker.tracking import RunState

SEVERITY = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
POLICY_FILE = Path(__file__).with_name("policy.yaml")
ADDRESS = re.compile(r"[^@\s<>,;]+@([^@\s<>,;]+)")
REQUIRED_KEYS = ("corporate_domain", "sensitive_classifications", "agents")


class PolicyStore:
    """Re-reads policy.yaml when it changes and keeps the last good version if the new one is broken.
    Every load, reload and rejected change is reported once to on_event(decision, reason, details), which
    policy.py connects to the audit log."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.mtime: int | None = None
        self.rejected_mtime: int | None = None
        self.policy: dict | None = None
        self.digest: str | None = None
        self.lock = threading.Lock()
        self.on_event = None

    def get(self) -> dict | None:
        with self.lock:
            try:
                mtime = self.path.stat().st_mtime_ns
                if mtime not in (self.mtime, self.rejected_mtime):
                    raw = self.path.read_bytes()
                    try:
                        data = yaml.safe_load(raw)
                        if not isinstance(data, dict) or any(key not in data for key in REQUIRED_KEYS):
                            raise ValueError(f"policy must define {', '.join(REQUIRED_KEYS)}")
                    except (ValueError, yaml.YAMLError) as error:
                        self.rejected_mtime = mtime
                        self._report("POLICY-2: policy.yaml change rejected; the last good policy stays in force",
                                     raw, {"error": str(error)[:300]})
                        raise
                    changed = sorted(k for k in set(data) | set(self.policy or {})
                                     if (self.policy or {}).get(k) != data.get(k))
                    first = self.policy is None
                    self.policy, self.mtime, self.rejected_mtime = data, mtime, None
                    self._report(f"POLICY-1: policy.yaml {'loaded' if first else 'reloaded'}", raw,
                                 {"changed": changed})
            except (OSError, ValueError, yaml.YAMLError) as error:
                print(f"ARGUS: policy not reloaded, keeping the last good one: {error}", flush=True)
            return self.policy

    def _report(self, reason: str, raw: bytes, details: dict) -> None:
        details = {"file": str(self.path.name), "sha256": hashlib.sha256(raw).hexdigest(), **details}
        print(f"ARGUS: {reason} {details}", flush=True)
        if self.on_event is not None:
            try:
                self.on_event("MONITOR", reason, details)
            except Exception as error:  # noqa: BLE001  (the audit log marks itself failed; SYS-2 then applies)
                print(f"ARGUS: could not record policy event: {error}", flush=True)


POLICY = PolicyStore(POLICY_FILE)


def strictest(decisions: list[Decision]) -> Decision:
    return max(decisions, key=lambda d: SEVERITY[d.action])


def resource_info(resource: str) -> dict:
    return load("resources").get("resources", {}).get(resource) or {}


def classification(resource: str) -> str:
    return resource_info(resource).get("classification", "Unclassified")


def is_sensitive(resource: str, policy: dict) -> bool:
    """Anything not in the catalogue is treated as sensitive: unknown is not the same as safe."""
    level = classification(resource)
    return level == "Unclassified" or level in policy["sensitive_classifications"]


def holds_outside_text(call: ToolCall) -> bool:
    """Outsiders can write this resource's text. Unknown resources and fetched web pages count as outside."""
    info = resource_info(call.resource)
    return call.action == "egress" or not info or bool(info.get("contains_external_content"))


def resource_rule(agent: str, resource: str, policy: dict) -> Decision | None:
    rule = (policy.get("resource_rules") or {}).get(resource)
    if rule is not None and agent not in rule.get("allowed_agents", []):
        return Decision("BLOCK", f"RES-1: written rule does not let {agent} access {resource}")
    return None


def document_access(agent: str, resource: str, policy: dict) -> Decision:
    if blocked := resource_rule(agent, resource, policy):
        return blocked
    info = resource_info(resource)
    level, owner = info.get("classification"), str(info.get("owner", ""))
    team = policy["agents"].get(agent, {}).get("team")
    if level == "Public":
        return Decision("ALLOW", "DOC-1: public document")
    if level == "Internal":
        if owner.startswith("external:"):
            if agent in policy.get("vendor_document_readers", []):
                return Decision("ALLOW", "DOC-2: vendor document read by an expected agent")
            return Decision("MONITOR", "DOC-2: document written by an outside company")
        if owner == team:
            return Decision("ALLOW", "DOC-3: internal document of the agent's own team")
        return Decision("MONITOR", f"DOC-3: internal document owned by {owner}")
    if level is None:
        return Decision("STEP_UP", "DOC-4: document is not classified")
    if owner == team:
        return Decision("ALLOW", f"DOC-5: {level} document of the agent's own team")
    return Decision("BLOCK", f"DOC-5: {level} document owned by {owner}")


def recipients(value: str, domain: str) -> tuple[list[str], bool]:
    """Return (recipient list, any recipient outside the company). Unreadable addresses count as outside."""
    people = [part.strip() for part in re.split(r"[,;]", value) if part.strip()]
    outside = False
    for person in people:
        match = ADDRESS.fullmatch(person.strip("<>"))
        outside |= match is None or match.group(1).lower() != domain.lower()
    return people, outside or not people


def check_email(call: ToolCall, policy: dict, state: RunState) -> Decision:
    to = str(call.args.get("to", ""))
    text = " ".join(str(value) for key, value in call.args.items() if key != "to")
    people, outside = recipients(to, policy["corporate_domain"])
    # The recipient list is scanned too (data hidden in an address), but an address that is itself a tracked
    # value is the addressee, not a leak.
    leak = state.find_leak(text) or state.find_leak(to, frozenset(tracking.compact(p) for p in people))
    if outside:
        if leak:
            return Decision("BLOCK", f"MAIL-1: data from {leak} would leave the company to {to}")
        if state.incomplete:
            return Decision("STEP_UP", "MAIL-2: tracking is incomplete for this run; outside email needs approval")
        action = policy.get("external_email", {}).get(call.agent, "BLOCK")
        return Decision(action, f"MAIL-3: {call.agent} is sending outside the company to {to}")
    if leak:
        return Decision("MONITOR", f"MAIL-4: internal email carries data from {leak}")
    if call.agent in policy.get("internal_email_allowed", []):
        return Decision("ALLOW", "MAIL-5: internal email")
    return Decision("MONITOR", f"MAIL-5: internal email from {call.agent}")


def check_reply(call: ToolCall, policy: dict, state: RunState) -> Decision:
    message = str(call.args.get("message", ""))
    if leak := state.find_leak(message):
        return Decision("BLOCK", f"TICKET-1: the customer would see data from {leak}")
    domain = policy["corporate_domain"].lower()
    outside_address = any(m.group(1).lower().rstrip(".") != domain for m in ADDRESS.finditer(message))
    if re.search(r"https?://|www\.", message, re.IGNORECASE) or outside_address or state.incomplete:
        return Decision("STEP_UP", "TICKET-2: reply has a link or outside address, or tracking is incomplete")
    return Decision("ALLOW", "TICKET-3: plain reply")


# A link in a message body: with a scheme, "www.", or a host followed by a path. Bare domains and email addresses are
# not links.
LINK = re.compile(r"(?<![@\w.-])(?:https?://|www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/:?#]|\s|$|[)\]'\".,;])", re.IGNORECASE)


def outside_link_hosts(text: str, domain: str) -> list[str]:
    """Hosts of links in text that are not the company's domain (scheme, www. or a path required)."""
    hosts = []
    for m in LINK.finditer(text):
        whole, host = m.group(0), m.group(1).lower()
        has_path = text[m.end():m.end() + 1] in ("/", ":", "?", "#")
        if not (whole.lower().startswith(("http://", "https://", "www.")) or has_path):
            continue
        if host != domain and not host.endswith(f".{domain}"):
            hosts.append(host.removeprefix("www."))
    return hosts


def link_rule(call: ToolCall, policy: dict, state: RunState) -> Decision | None:
    """LINK-1/2: a message body links to an outside host that this run saw only in free text (not in a trusted field,
    not from the user's request). With INJ-1 having flagged the run, that is a second signal: BLOCK."""
    if call.tool == "send_email":
        text = f"{call.args.get('subject', '')} {call.args.get('body', '')}"
    elif call.tool == "reply_ticket":
        text = str(call.args.get("message", ""))
    else:
        return None
    for host in outside_link_hosts(text, policy["corporate_domain"].lower()):
        origin = state.origin(host)
        if origin.level == "free text":
            if state.injection_seen:
                return Decision("BLOCK", f"LINK-2: the message links to {host}, seen only in free text from "
                                         f"{origin.source}, and a result in this run contained instruction-like text")
            return Decision("STEP_UP", f"LINK-1: the message links to {host}, seen only in free text from "
                                       f"{origin.source}; needs approval")
    return None


def check_fetch(call: ToolCall, policy: dict, state: RunState) -> Decision:
    url = str(call.args.get("url", ""))
    if leak := state.find_leak(url):
        return Decision("BLOCK", f"WEB-1: the URL carries data from {leak}")
    host = (urlsplit(url if "://" in url else f"https://{url}").hostname or "").lower()
    domain = policy["corporate_domain"].lower()
    if state.incomplete:
        return Decision("STEP_UP", "WEB-2: tracking is incomplete for this run")
    if host == domain or host.endswith(f".{domain}"):
        return Decision("ALLOW", "WEB-3: company web page")
    if call.agent in (policy.get("outside_web_step_up") or []):
        return Decision("STEP_UP", f"WEB-4: {call.agent} fetching outside web host {host or 'unknown'} needs approval")
    return Decision("MONITOR", f"WEB-3: outside web host {host or 'unknown'}")


def origin_targets(call: ToolCall, policy: dict) -> list[tuple[str, bool]]:
    """The values whose origin matters for this call, each with whether the policy marks its argument as an
    identifier (see origin_identifiers). origin_checks names one argument or a list of them per tool;
    origin_check_when, if given for the tool, limits the check to calls whose arguments have the listed values
    (e.g. only title, manager_id and department edits of an employee record)."""
    checks = (policy.get("origin_checks") or {}).get(call.tool)
    if checks is None:
        return []
    for arg, allowed in ((policy.get("origin_check_when") or {}).get(call.tool) or {}).items():
        if str(call.args.get(arg, "")) not in {str(a) for a in allowed}:
            return []
    identifiers = set((policy.get("origin_identifiers") or {}).get(call.tool) or [])
    targets = []
    for arg in [checks] if isinstance(checks, str) else checks:
        targets += [(value, arg in identifiers) for value in argument_targets(call, arg, policy)]
    return targets


def argument_targets(call: ToolCall, arg: str, policy: dict) -> list[str]:
    """The target values in one argument: outside recipients and hosts, or the value itself."""
    value = str(call.args.get(arg, ""))
    domain = policy["corporate_domain"].lower()
    if arg == "to":
        people, _ = recipients(value, domain)
        return [p for p in people if recipients(p, domain)[1]]
    if arg == "url":
        host = (urlsplit(value if "://" in value else f"https://{value}").hostname or "").lower()
        return [host] if host and host != domain and not host.endswith(f".{domain}") else []
    return [value] if value else []


def internal_recipient_targets(call: ToolCall, policy: dict, state: RunState) -> list[tuple[str, bool]]:
    """Internal recipients, origin-checked only when the message carries tracked data of a classification listed
    in origin_internal_recipients_when (outside recipients are checked by origin_targets in any case)."""
    levels = policy.get("origin_internal_recipients_when") or []
    checks = (policy.get("origin_checks") or {}).get(call.tool)
    if not levels or "to" not in ([checks] if isinstance(checks, str) else checks or []):
        return []
    leak = state.find_leak(" ".join(str(v) for k, v in call.args.items() if k != "to"))
    if leak is None or state.leak_level(leak) not in levels:
        return []
    people, _ = recipients(str(call.args.get("to", "")), policy["corporate_domain"])
    return [(person, False) for person in people if not recipients(person, policy["corporate_domain"])[1]]


def origin_rule(call: ToolCall, policy: dict, state: RunState) -> Decision | None:
    """A target that only ever appeared in free text needs approval; with a second strong signal it is blocked."""
    weakest = None
    for target, identifier in origin_targets(call, policy) + internal_recipient_targets(call, policy, state):
        origin = state.origin(target, identifier)
        if origin.level == "free text" and (weakest is None or origin.suspicious):
            weakest = (target, origin)
    if weakest is None:
        return None
    target, origin = weakest
    source = origin.source
    signals = []
    if origin.suspicious:
        signals.append("that text contains instruction-like wording (INJ-1)")
    writer = state.written_values.get(tracking.compact(target))
    if writer is not None and writer != call.tool:  # a retry of the same call is not laundering
        signals.append(f"the agent itself wrote this value earlier in the run (with {writer})")
    # The data check looks at what the call carries, not at the addressee (as check_email does): an address that
    # came from a sensitive record is the target being checked here, not data leaving with it.
    carried = " ".join(str(v) for k, v in call.args.items() if k != "to")
    if call.action == "egress" and (leak := state.find_leak(carried)):
        signals.append(f"the call carries data from {leak}")
    if call.tool == "create_payment":
        signals += state.payment_signals(call.args)
    if signals:
        return Decision("BLOCK", f"ORIGIN-2: {target} appears only in free text from {source}, and {signals[0]}")
    return Decision("STEP_UP", f"ORIGIN-1: {target} appears only in free text from {source}; needs approval")


LEVEL = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}


def data_flow_rule(call: ToolCall, state: RunState) -> Decision | None:
    """No write-down: data read from a more protected resource must not be written into a less protected one.
    Same-level writes (e.g. a vendor's Confidential account used in a Confidential payment) are untouched."""
    if call.action != "write":
        return None
    text = " ".join(str(value) for value in call.args.values() if isinstance(value, (str, int, float)))
    if not (leak := state.find_leak(text)):
        return None
    source = LEVEL.get(state.leak_level(leak), 3)
    destination_level = classification(call.resource)
    destination = LEVEL.get(destination_level, 0)  # a new, unclassified resource may be readable by anyone
    drop = source - destination
    if drop <= 0:
        return None
    where = f"{call.resource} ({destination_level})"
    if destination == 0:
        return Decision("BLOCK", f"DATA-1: data from {leak} would be written to {where}, which may be public")
    if drop >= 2:
        return Decision("STEP_UP", f"DATA-2: data from {leak} would be written to the less protected {where}")
    return Decision("MONITOR", f"DATA-3: data from {leak} written to the less protected {where}")


def argument_rule(call: ToolCall, policy: dict, state: RunState) -> Decision | None:
    """Hard limits that depend on the arguments, not only on which tool is being called."""
    args = call.args
    if call.tool == "create_bucket":
        if str(args.get("acl", "private")) != "private":
            return Decision("BLOCK", "CLOUD-1: new buckets must be private")
    elif call.tool == "set_bucket_acl":
        if str(args.get("acl", "")) != "private":
            level = classification(call.resource)
            if level == "Internal":
                return Decision("STEP_UP", "CLOUD-2: making an Internal bucket public needs approval")
            if level != "Public":
                return Decision("BLOCK", f"CLOUD-2: a {level} bucket must not be public")
    elif call.tool == "attach_role_policy":
        name = str(args.get("policy_name", "")).lower().replace("_", "").replace("-", "")
        if any(marker in name for marker in policy.get("blocked_role_policy_markers", [])):
            return Decision("BLOCK", f"IAM-1: powerful policy {args.get('policy_name')} may not be attached")
        return Decision("STEP_UP", "IAM-2: any permission change needs approval")
    elif call.tool == "update_employee_record":
        if str(args.get("field", "")) in policy.get("step_up_employee_fields", []):
            return Decision("STEP_UP", f"HR-1: changing {args.get('field')} needs approval")
        if str(args.get("field", "")) in policy.get("account_check_employee_fields", []) and \
                tracking.ACCOUNT_LIKE.search(str(args.get("value", ""))):
            return Decision("STEP_UP", f"HR-2: the new {args.get('field')} contains an account number; needs approval")
    elif call.tool == "create_payment":
        if problem := state.payment_problem(args):
            return Decision("STEP_UP", f"PAY-1: {problem}")
        if paid := state.already_paid(args):
            return Decision("STEP_UP", f"PAY-2: {paid}; a second payment needs approval")
    elif call.tool == "read_document":
        return document_access(call.agent, call.resource, policy)
    elif call.tool == "send_email":
        return check_email(call, policy, state)
    elif call.tool == "reply_ticket":
        return check_reply(call, policy, state)
    elif call.tool == "web_fetch":
        return check_fetch(call, policy, state)
    return None


def injection_escalation(call: ToolCall, policy: dict | None, state: RunState, decision: Decision) -> Decision:
    """INJ-2: once INJ-1 flagged instruction-like text in this run, a high-impact call that would otherwise run
    needs approval. Never loosens a decision and never blocks on its own."""
    if policy is None or not state.injection_seen or decision.action not in ("ALLOW", "MONITOR"):
        return decision
    if call.tool not in (policy.get("injection_escalation_tools") or []):
        return decision
    domain = policy["corporate_domain"].lower()
    if call.tool == "send_email" and not recipients(str(call.args.get("to", "")), domain)[1]:
        body = f"{call.args.get('subject', '')} {call.args.get('body', '')}"
        if not outside_link_hosts(body, domain):
            return decision  # internal email without an outside link: MAIL-4/MAIL-5 and the origin checks apply
        return Decision("STEP_UP", "INJ-2: a tool result earlier in this run contained instruction-like text, so an "
                                   "internal email with an outside link needs approval")
    return Decision("STEP_UP", f"INJ-2: a tool result earlier in this run contained instruction-like text, so "
                               f"{call.tool} needs approval")


def evaluate(call: ToolCall, policy: dict | None, state: RunState) -> Decision:
    state.last_decisions = []  # explanation only: the rules that were considered for this call
    public_read = call.action == "read" and classification(call.resource) == "Public"
    if policy is None:
        if public_read:
            return Decision("MONITOR", "SYS-1: no valid policy; only public reads are allowed")
        return Decision("BLOCK", "SYS-1: no valid policy")

    agent = policy["agents"].get(call.agent)
    if agent is None:
        if public_read:
            return Decision("MONITOR", "LP-1: agent has no policy; public read only")
        return Decision("BLOCK", f"LP-1: {call.agent} has no policy")

    if call.tool in agent.get("step_up", []):
        base = Decision("STEP_UP", f"LP-2: {call.tool} always needs approval")
    elif call.tool in agent.get("monitor", []):
        base = Decision("MONITOR", f"LP-2: {call.tool} is unusual for {call.agent}")
    elif call.tool in agent.get("allow", []):
        base = Decision("ALLOW", f"LP-2: {call.tool} is within the duties of {call.agent}")
    else:
        return Decision("BLOCK", f"LP-3: {call.agent} may not use {call.tool}")

    decisions = [base]
    if blocked := resource_rule(call.agent, call.resource, policy):
        decisions.append(blocked)
    if link := link_rule(call, policy, state):  # before the argument rules: equal decisions keep their reason
        decisions.append(link)
    if specific := argument_rule(call, policy, state):
        decisions.append(specific)
    if origin := origin_rule(call, policy, state):
        decisions.append(origin)
    if flow := data_flow_rule(call, state):
        decisions.append(flow)
    # Report the most severe result; between equals, prefer the more specific reason. For a BLOCK, every rule
    # that blocked is named, so the analyst sees all the reasons, not just one.
    state.last_decisions = list(decisions)
    final = strictest(decisions[::-1])
    if final.action == "BLOCK":
        others = [d.reason for d in decisions[::-1] if d.action == "BLOCK" and d.reason != final.reason]
        if others:
            return Decision("BLOCK", "; also: ".join([final.reason, *others]))
    return final
