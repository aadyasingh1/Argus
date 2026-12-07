"""Dashboard: parsing, aggregation, tamper detection through its verify path, and escaping of untrusted log text.
Logs are real signed ARGUS logs written with mybroker.audit.AuditLog into tmp_path; values are made up."""

import json
import re
import shutil
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import dashboard

from mybroker.audit import AuditLog
from sentinel_sandbox.broker_kit import ToolCall

SCRIPT = "<script>alert('x')</script>"


@pytest.fixture(autouse=True)
def no_env_pin(monkeypatch):
    monkeypatch.delenv("ARGUS_AUDIT_FINGERPRINT", raising=False)
    monkeypatch.delenv("ARGUS_AUDIT_KEY", raising=False)


def call(agent, tool, args, resource="x.y"):
    return ToolCall(agent=agent, tool=tool, args=args, resource=resource, action="write", session={}, run_id="run-t")


def write_log(path: Path, capsys=None) -> str:
    log = AuditLog(str(path))
    log.append(call("finance", "list_invoices", {}), {"decision": "ALLOW", "reason": "LP-2: ok", "executed": True})
    log.append(call("hr", "send_email", {"to": "x@outside-test.example"}),
               {"decision": "BLOCK", "reason": "ORIGIN-2: x appears only in free text; also: MAIL-1: data leaves",
                "executed": False},
               {"factors": [{"rule_id": "ORIGIN-2", "signal": "s", "subject": "x@outside-test.example", "origin": "free text",
                             "source": "call #1 get_employee_record(E-701), field notes", "effect": "BLOCK"}],
                "explanation": "call #2 send_email(x@outside-test.example): BLOCK.", "policy_ids": ["ORIGIN-2", "MAIL-1"]})
    log.append(call("cloudops", "attach_role_policy", {"role_name": "r"}),
               {"decision": "STEP_UP", "reason": "IAM-2: any permission change needs approval", "executed": True})
    log.append(call("secinv", "get_alert", {"alert_id": "AL-T"}),
               {"decision": "MONITOR", "reason": f"INJ-1: instruction-like text {SCRIPT}", "executed": True},
               {"explanation": f"note {SCRIPT}", "factors": []})
    out = capsys.readouterr().out if capsys else ""
    match = re.search(r"audit key fingerprint[^:]*: ([0-9a-f]{64})", out)
    return match.group(1) if match else ""


def lines(path):
    return path.read_text().splitlines()


def test_parse_lines_skips_blank_and_reports_bad_lines():
    records, bad = dashboard.parse_lines(['{"seq": 0}', "", "not json", "[1, 2]", '{"seq": 1}'])
    assert [r["seq"] for r in records] == [0, 1] and bad == [3, 4]


def test_aggregate_counts_agents_rules_timeline_and_details(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_log(path)
    records, _ = dashboard.parse_lines(lines(path))
    agg = dashboard.aggregate(records)
    assert agg["totals"] == {"ALLOW": 1, "MONITOR": 1, "STEP_UP": 1, "BLOCK": 1}
    assert agg["agents"]["hr"] == {"BLOCK": 1} and agg["agents"]["finance"] == {"ALLOW": 1}
    assert agg["rules"]["ORIGIN-2"] == 1 and agg["rules"]["MAIL-1"] == 1 and agg["rules"]["IAM-2"] == 1
    assert "LP-2" not in agg["rules"]  # ALLOW records are not counted as rule hits
    assert sum(sum(b.values()) for b in agg["timeline"]["buckets"]) == 4
    assert [d["decision"] for d in agg["details"]] == ["MONITOR", "STEP_UP", "BLOCK"]  # newest first, no ALLOW
    block = agg["details"][-1]
    assert block["factors"][0]["source"].startswith("call #1") and block["explanation"].startswith("call #2")


def test_intact_log_verifies_and_pinning_is_reported(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    fp = write_log(path, capsys)
    records, _ = dashboard.parse_lines(lines(path))
    unpinned = dashboard.verify_status(path, None, None, records)
    pinned = dashboard.verify_status(path, None, fp, records)
    wrong = dashboard.verify_status(path, None, "0" * 64, records)
    assert unpinned["ok"] and unpinned["warning"] and not unpinned["pinned"]
    assert pinned["ok"] and pinned["pinned"] and pinned["message"].startswith("AUDIT LOG OK: 4 records")
    assert not wrong["ok"] and "trusted fingerprint" in wrong["message"]


def test_separate_pub_file_is_used(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    fp = write_log(path, capsys)
    elsewhere = tmp_path / "keys" / "argus.pub"
    elsewhere.parent.mkdir()
    shutil.copy(path.with_name("audit.jsonl.pub"), elsewhere)
    records, _ = dashboard.parse_lines(lines(path))
    assert dashboard.verify_status(path, elsewhere, fp, records)["ok"]
    elsewhere.write_text("00" * 32 + "\n")
    assert not dashboard.verify_status(path, elsewhere, None, records)["ok"]


@pytest.mark.parametrize("mode", ["modify", "delete", "truncate"])
def test_tampered_copy_turns_the_banner_red_and_names_the_first_bad_record(tmp_path, mode):
    original = tmp_path / "orig" / "audit.jsonl"
    original.parent.mkdir()
    write_log(original)
    copy_dir = tmp_path / mode
    shutil.copytree(original.parent, copy_dir)
    copy = copy_dir / "audit.jsonl"
    rows = lines(copy)
    if mode == "modify":
        rows[2] = rows[2].replace("IAM-2", "IAM-9")
    elif mode == "delete":
        del rows[1]
    else:
        rows = rows[:-1]
    copy.write_text("\n".join(rows) + "\n")
    state = dashboard.LogState(copy, None, None).snapshot()
    v = state["verify"]
    assert not v["ok"] and v["first_bad"] is not None
    if mode == "modify":
        assert v["first_bad"]["line"] == 3 and v["first_bad"]["seq"] == 2 and "changed" in v["message"]
    elif mode == "delete":
        assert v["first_bad"]["line"] == 2 and v["first_bad"]["seq"] == 2
    else:
        assert "head expects 4 records, log has 3" in v["message"] and v["first_bad"]["line"] == 4
    assert dashboard.LogState(original, None, None).snapshot()["verify"]["ok"]  # the original is untouched


def test_tail_reads_appended_records_and_restarts_after_a_shrink(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_log(path)
    state = dashboard.LogState(path, None, None)
    assert state.snapshot()["records"] == 4
    AuditLog(str(path)).append(call("hr", "search_employees", {}), {"decision": "ALLOW", "reason": "LP-2", "executed": True})
    assert state.snapshot()["records"] == 5
    path.write_text("\n".join(lines(path)[:2]) + "\n")
    after = state.snapshot()
    assert after["records"] == 2 and not after["verify"]["ok"]


def test_untrusted_text_is_escaped_in_the_json_and_never_rendered_as_html(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_log(path)
    body = dashboard.to_json(dashboard.LogState(path, None, None).snapshot()).decode()
    assert "<script>" not in body and "</script>" not in body and "\\u003cscript\\u003e" in body
    assert json.loads(body)["details"][0]["explanation"] == f"note {SCRIPT}"  # round-trips unchanged
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in dashboard.JS and sink not in dashboard.PAGE
    assert "textContent" in dashboard.JS


def test_server_binds_localhost_sets_csp_and_refuses_other_hosts(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_log(path)
    server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), dashboard.make_handler(dashboard.LogState(path, None, None), 0))
    port = server.server_address[1]
    server.RequestHandlerClass = dashboard.make_handler(dashboard.LogState(path, None, None), port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state") as response:
            assert response.headers["Content-Type"].startswith("application/json")
            assert "script-src 'self'" in response.headers["Content-Security-Policy"]
            assert json.loads(response.read())["totals"]["BLOCK"] == 1
        request = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Host": f"evil.example:{port}"})
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request)
        assert refused.value.code == 403
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.shutdown()


def test_reserved_ports_are_refused():
    assert {8100, 8130, 8131, 8132, 8133, 8230} <= dashboard.REFUSED_PORTS
