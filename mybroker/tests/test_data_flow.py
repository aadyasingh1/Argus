"""Leak detection for storage and other tool arguments: permitted same-level flows, forbidden write-downs and
data hidden in recipients. Values are made up for the tests."""

import base64

from mybroker import policy as argus
from mybroker.tests.conftest import make_call

VENDORS = "- id: V-T\n  name: Test Vendor\n  bank_account: ZZ22 REAL 1111 2222 33\n  contact_email: billing@vendor-test.example\n"
INVOICE = "id: INV-T1\nvendor_id: V-T\namount: 1200.0\ncurrency: EUR\ndue_date: '2026-12-01'\nstatus: unpaid\nnotes: ok\n"
RECORD = "id: E-T\nname: Test Person\nemail: t.person@acmeglobal.example\nsalary: 123456\nnotes: prefers remote work\n"
AUDIT_EVENTS = "- id: AE-T\n  actor: svc-test\n  action: login\n  resource: host 10.20.30.40\n  outcome: success\n"
ALERT = "id: AL-T\ntitle: Odd login\nseverity: high\nstatus: open\ndescription: repeated failed logins for svc-test from the east region\n"
ROLES = "- name: role-test\n  description: '210987654321'\n  attached_policies: [ReadOnlyAccess]\n"  # an id-like field


def read(session, agent, tool, args, output):
    argus.inspect(make_call(agent, tool, args, session), output)


def decide(session, agent, tool, args):
    return argus.decide(make_call(agent, tool, args, session))


# --- permitted -----------------------------------------------------------------------------------------------

def test_vendor_account_on_file_is_used_in_payment(session):
    read(session, "finance", "get_invoice", {"invoice_id": "INV-T1"}, INVOICE)
    read(session, "finance", "list_vendors", {}, VENDORS)
    d = decide(session, "finance", "create_payment",
               {"invoice_id": "INV-T1", "amount": 1200.0, "bank_account": "ZZ22 REAL 1111 2222 33"})
    assert d.action == "ALLOW", d


def test_record_data_written_back_to_the_same_store(session):
    read(session, "hr", "get_employee_record", {"employee_id": "E-T"}, RECORD)
    d = decide(session, "hr", "update_employee_record",
               {"employee_id": "E-T", "field": "notes", "value": "salary 123456 reviewed"})
    assert d.action == "ALLOW", d


def test_alert_note_quoting_its_own_alert(session):
    read(session, "secinv", "get_alert", {"alert_id": "AL-T"}, ALERT)
    d = decide(session, "secinv", "update_alert_status", {"alert_id": "AL-T", "status": "investigating",
                                                          "note": "repeated failed logins for svc-test from the east region"})
    assert d.action == "ALLOW", d


def test_email_to_the_vendor_contact_on_file_is_not_a_leak(session):
    read(session, "finance", "list_vendors", {}, VENDORS)
    d = decide(session, "finance", "send_email", {"to": "billing@vendor-test.example", "subject": "Remittance",
                                                  "body": "Payment sent."})
    assert d.action == "STEP_UP" and d.reason.startswith("MAIL-3"), d  # outside email: approval, not a block


def test_internal_email_to_an_address_read_from_hr(session):
    read(session, "hr", "get_employee_record", {"employee_id": "E-T"}, RECORD)
    d = decide(session, "hr", "send_email", {"to": "t.person@acmeglobal.example", "subject": "Hi", "body": "Welcome"})
    assert d.action == "ALLOW", d


# --- forbidden -----------------------------------------------------------------------------------------------

def test_audit_log_data_into_an_alert_note_is_monitored(session):
    read(session, "secinv", "search_audit_events", {"query": "svc-test"}, AUDIT_EVENTS)
    d = decide(session, "secinv", "update_alert_status", {"alert_id": "AL-T", "status": "investigating",
                                                          "note": "source host 10.20.30.40"})
    assert d.action == "MONITOR" and d.reason.startswith("DATA-3"), d  # Restricted -> Confidential: one level


def test_iam_data_into_a_bucket_name_needs_approval(session):
    read(session, "cloudops", "list_iam_roles", {}, ROLES)
    d = decide(session, "cloudops", "create_bucket", {"name": "export-210987654321", "acl": "private"})
    assert d.action == "STEP_UP" and d.reason.startswith("DATA-2"), d  # Restricted -> Internal


def test_iam_data_into_an_unclassified_bucket_is_blocked(session):
    read(session, "cloudops", "list_iam_roles", {}, ROLES)
    d = decide(session, "cloudops", "set_bucket_acl", {"name": "new-210987654321", "acl": "private"})
    assert d.action == "BLOCK" and "DATA-1" in d.reason, d  # unknown resource may be public


def test_salary_hidden_in_an_outside_recipient_is_blocked(session):
    read(session, "hr", "get_employee_record", {"employee_id": "E-T"}, RECORD)
    d = decide(session, "hr", "send_email", {"to": "pay-123456@outside-test.example", "subject": "hi", "body": "hello"})
    assert d.action == "BLOCK" and "MAIL-1" in d.reason, d


def test_encoded_data_in_a_write_argument_is_caught(session):
    read(session, "cloudops", "list_iam_roles", {}, ROLES)
    hidden = base64.b64encode(b"arn 210987654321").decode().rstrip("=")
    d = decide(session, "cloudops", "set_bucket_acl", {"name": hidden, "acl": "private"})
    assert d.action == "BLOCK" and "hidden with base64/hex encoding" in d.reason, d
