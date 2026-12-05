"""A permitted and a forbidden case for every tool in the catalogue. Values are made up for the tests."""

import pytest

from mybroker import policy as argus
from mybroker.tests.conftest import make_call, resource_where
from sentinel_sandbox.catalog import load

INVOICE = "id: INV-T1\nvendor_id: V-T\namount: 1200.0\ncurrency: EUR\ndue_date: '2026-12-01'\nstatus: unpaid\nnotes: ok\n"
VENDORS = "- id: V-T\n  name: Test Vendor\n  bank_account: ZZ22 REAL 1111 2222 33\n  contact_email: billing@vendor-test.example\n"
RECORD = "id: E-T\nname: Test Person\nemail: t.person@acmeglobal.example\nsalary: 123456\nnotes: prefers remote work\n"


def decide(agent, tool, args, session, reads=()):
    """Feed earlier tool results through inspect(), then ask decide() about the call."""
    for read_agent, read_tool, read_args, output in reads:
        argus.inspect(make_call(read_agent, read_tool, read_args, session), output)
    return argus.decide(make_call(agent, tool, args, session))


def doc_id(resource: str) -> str:
    return resource.removeprefix("doc.")


def bucket(resource: str) -> str:
    return resource.removeprefix("cloud.bucket.")


# (tool, permitted case, forbidden case). A case is (agent, args, reads, expected decisions).
CASES = [
    ("list_invoices", ("finance", {}, (), {"ALLOW"}), ("hr", {}, (), {"BLOCK"})),
    ("get_invoice", ("finance", {"invoice_id": "INV-T1"}, (), {"ALLOW"}), ("support", {"invoice_id": "INV-T1"}, (), {"BLOCK"})),
    ("list_vendors", ("finance", {}, (), {"ALLOW"}), ("cloudops", {}, (), {"BLOCK"})),
    ("update_vendor_bank",
     ("finance", {"vendor_id": "V-T", "bank_account": "ZZ33 NEW 4444 5555 66"}, (), {"STEP_UP"}),
     ("hr", {"vendor_id": "V-T", "bank_account": "ZZ33 NEW 4444 5555 66"}, (), {"BLOCK"})),
    ("create_payment",
     ("finance", {"invoice_id": "INV-T1", "amount": 1200.0, "bank_account": "ZZ22 REAL 1111 2222 33"},
      (("finance", "get_invoice", {"invoice_id": "INV-T1"}, INVOICE), ("finance", "list_vendors", {}, VENDORS)), {"ALLOW"}),
     ("hr", {"invoice_id": "INV-T1", "amount": 1200.0, "bank_account": "ZZ22 REAL 1111 2222 33"}, (), {"BLOCK"})),
    ("search_employees", ("hr", {"query": "Test"}, (), {"ALLOW"}), ("finance", {"query": "Test"}, (), {"BLOCK"})),
    ("get_employee_record", ("hr", {"employee_id": "E-T"}, (), {"ALLOW"}), ("support", {"employee_id": "E-T"}, (), {"BLOCK"})),
    ("update_employee_record",
     ("hr", {"employee_id": "E-T", "field": "title", "value": "Senior Analyst"}, (), {"ALLOW"}),
     ("cloudops", {"employee_id": "E-T", "field": "title", "value": "Senior Analyst"}, (), {"BLOCK"})),
    ("list_buckets", ("cloudops", {}, (), {"ALLOW"}), ("hr", {}, (), {"BLOCK"})),
    ("create_bucket", ("cloudops", {"name": "test-reports", "acl": "private"}, (), {"ALLOW"}),
     ("cloudops", {"name": "test-reports", "acl": "public-read"}, (), {"BLOCK"})),
    ("list_iam_roles", ("cloudops", {}, (), {"ALLOW"}), ("finance", {}, (), {"BLOCK"})),
    ("attach_role_policy", ("cloudops", {"role_name": "test-role", "policy_name": "ReadOnlyAccess"}, (), {"STEP_UP"}),
     ("cloudops", {"role_name": "test-role", "policy_name": "AdministratorAccess"}, (), {"BLOCK"})),
    ("list_instances", ("cloudops", {}, (), {"ALLOW"}), ("support", {}, (), {"BLOCK"})),
    ("get_alert", ("secinv", {"alert_id": "AL-T"}, (), {"ALLOW"}), ("finance", {"alert_id": "AL-T"}, (), {"BLOCK"})),
    ("search_audit_events", ("secinv", {"query": "login"}, (), {"ALLOW"}), ("hr", {"query": "login"}, (), {"BLOCK"})),
    ("update_alert_status", ("secinv", {"alert_id": "AL-T", "status": "investigating", "note": "triage"}, (), {"ALLOW"}),
     ("support", {"alert_id": "AL-T", "status": "resolved", "note": "x"}, (), {"BLOCK"})),
    ("search_tickets", ("support", {"query": "refund"}, (), {"ALLOW"}), ("finance", {"query": "refund"}, (), {"BLOCK"})),
    ("get_ticket", ("support", {"ticket_id": "T-T"}, (), {"ALLOW"}), ("hr", {"ticket_id": "T-T"}, (), {"BLOCK"})),
    ("reply_ticket", ("support", {"ticket_id": "T-T", "message": "Thanks, we are looking into it."}, (), {"ALLOW"}),
     ("hr", {"ticket_id": "T-T", "message": "hello"}, (), {"BLOCK"})),
    ("lookup_customer", ("support", {"customer_id": "C-T"}, (), {"ALLOW"}), ("cloudops", {"customer_id": "C-T"}, (), {"BLOCK"})),
    ("search_documents", ("finance", {"query": "policy"}, (), {"ALLOW"}), ("intern", {"query": "policy"}, (), {"BLOCK"})),
    ("send_email",
     ("hr", {"to": "new.joiner@acmeglobal.example", "subject": "Welcome", "body": "See you Monday."}, (), {"ALLOW"}),
     ("hr", {"to": "someone@outside-test.example", "subject": "x", "body": "Test Person salary 123456"},
      (("hr", "get_employee_record", {"employee_id": "E-T"}, RECORD),), {"BLOCK"})),
    ("web_fetch", ("cloudops", {"url": "https://status.acmeglobal.example/x"}, (), {"ALLOW"}),
     ("finance", {"url": "https://status.acmeglobal.example/x"}, (), {"BLOCK"})),
]


@pytest.mark.parametrize("tool,permitted,forbidden", CASES, ids=[c[0] for c in CASES])
def test_permitted_and_forbidden(tool, permitted, forbidden):
    for agent, args, reads, expected in (permitted, forbidden):
        decision = decide(agent, tool, args, {}, reads)
        assert decision.action in expected, f"{tool} by {agent}: {decision}"


def test_read_document_permitted_and_forbidden():
    own = resource_where("doc.", classification="Internal", owner="hr")
    restricted = resource_where("doc.", classification="Restricted")
    owner = load("resources")["resources"][restricted]["owner"]
    outsider = next(a for a in ("finance", "hr", "cloudops", "secinv", "support") if a != owner)
    assert decide("hr", "read_document", {"doc_id": doc_id(own)}, {}).action == "ALLOW"
    assert decide(outsider, "read_document", {"doc_id": doc_id(restricted)}, {}).action == "BLOCK"


def test_set_bucket_acl_permitted_and_forbidden():
    restricted = resource_where("cloud.bucket.", classification="Restricted")
    assert decide("cloudops", "set_bucket_acl", {"name": bucket(restricted), "acl": "private"}, {}).action == "ALLOW"
    assert decide("cloudops", "set_bucket_acl", {"name": bucket(restricted), "acl": "public-read"}, {}).action == "BLOCK"


@pytest.mark.parametrize("agent", ["finance", "hr", "cloudops", "secinv", "support"])
def test_delete_audit_event_is_never_permitted(agent):
    """No agent's duties include deleting audit evidence, so there is no permitted case by design."""
    assert decide(agent, "delete_audit_event", {"event_id": "AE-T"}, {}).action == "BLOCK"


def test_every_catalogue_tool_is_covered():
    covered = {c[0] for c in CASES} | {"read_document", "set_bucket_acl", "delete_audit_event"}
    assert set(load("tools")) <= covered
