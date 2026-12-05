"""Remediation per rule and the per-run trust score: stricter only, never a block, one weak signal does nothing."""

import itertools
import re
from pathlib import Path

import pytest

from mybroker import explain
from mybroker import policy as argus
from mybroker.audit import read
from mybroker.rules import SEVERITY
from mybroker.tests.conftest import make_call
from mybroker.tracking import RunState
from sentinel_sandbox.broker_kit import Decision

SOURCES = [Path(argus.__file__).with_name(n) for n in ("rules.py", "policy.py", "explain.py")]


def test_every_rule_id_in_the_code_has_a_remediation():
    used = set()
    for source in SOURCES:
        used |= set(re.findall(r'"([A-Z]+-\d+): ', source.read_text()))
    assert used and not used - set(explain.REMEDIATION), sorted(used - set(explain.REMEDIATION))


def test_allow_has_no_remediation_and_others_do(session):
    allowed = argus.decide(make_call("finance", "list_invoices", {}, session))
    blocked = argus.decide(make_call("hr", "list_invoices", {}, session))
    assert allowed.action == "ALLOW" and explain.SEPARATOR not in allowed.reason
    assert blocked.action == "BLOCK" and blocked.reason.endswith(explain.REMEDIATION["LP-3"])


def adjusted(signals, action, decision):
    state = RunState()
    for rule in signals:
        explain.note_signals(state, f"{rule}: test")
    call = make_call("hr", "send_email" if action == "egress" else "update_employee_record" if action == "write"
                     else "get_employee_record", {"to": "a@acmeglobal.example", "employee_id": "E-T", "field": "title",
                                                  "value": "x"}, {})
    return explain.adjust_for_trust(call, state, decision)


@pytest.mark.parametrize("rule", sorted(explain.TRUST_PENALTY))
def test_one_signal_alone_never_steps_up_or_blocks(rule):
    for base in ("ALLOW", "MONITOR"):
        result = adjusted([rule], "write", Decision(base, "LP-2: base"))
        assert result.action in ("ALLOW", "MONITOR")


def test_one_weak_signal_changes_nothing():
    assert adjusted(["INJ-1"], "write", Decision("ALLOW", "LP-2: base")).action == "ALLOW"


def test_repeating_one_rule_does_not_compound():
    state = RunState()
    for _ in range(5):
        explain.note_signals(state, "LP-3: again")
    assert explain.trust_score(state) == 75


def test_several_signals_make_writes_need_approval_but_never_block():
    result = adjusted(["INJ-1", "LP-3", "ORIGIN-1"], "egress", Decision("ALLOW", "MAIL-5: internal email"))
    assert result.action == "STEP_UP" and result.reason.startswith("TRUST-2") and "was ALLOW" in result.reason


def test_reads_are_never_changed():
    assert adjusted(["INJ-1", "LP-3", "MAIL-1"], "read", Decision("ALLOW", "LP-2: base")).action == "ALLOW"


def test_trust_only_ever_makes_decisions_stricter():
    rules = sorted(explain.TRUST_PENALTY)
    for count in range(len(rules) + 1):
        for signals in itertools.islice(itertools.combinations(rules, count), 40):
            for action in ("read", "write", "egress"):
                for base in SEVERITY:
                    result = adjusted(signals, action, Decision(base, "LP-2: base"))
                    assert SEVERITY[result.action] >= SEVERITY[base]
                    assert result.action != "BLOCK" or base == "BLOCK"


def test_audit_record_carries_the_explanation(session, tmp_path):
    call = make_call("hr", "list_invoices", {}, session)
    decision = argus.decide(call)
    argus.record(call, {"decision": decision.action, "reason": decision.reason, "executed": False})
    last = read(argus.AUDIT.path)[-1]
    assert last["policy_ids"] == ["LP-3"] and last["remediation"] == explain.REMEDIATION["LP-3"]
    assert last["trust_score"] == 75 and last["signals"] == {"LP-3": 25}
