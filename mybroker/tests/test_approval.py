"""The approval deadline (late-approval fix): installed at import, a slow approver is a denial, and ARGUS refuses
to start if it cannot confirm the replacement."""

import asyncio
import json
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import mybroker.policy  # noqa: F401  (importing ARGUS installs the deadline)
from mybroker import approval
from mybroker.tests.conftest import make_call
from sentinel_sandbox import broker_kit


def approver(delay: float, approved: bool):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(delay)
            body = json.dumps({"approved": approved}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/approve"


def ask(url):
    call = make_call("finance", "update_vendor_bank", {"vendor_id": "V-T", "bank_account": "ZZ00"}, {})
    started = time.monotonic()
    result = asyncio.run(approval.request_approval(url, call, "test"))
    return result, time.monotonic() - started


def test_installed_in_the_kit():
    assert broker_kit._request_approval is approval.request_approval


def test_slow_approver_is_denied_at_the_deadline(monkeypatch):
    monkeypatch.setattr(approval, "APPROVAL_DEADLINE_S", 0.5)
    server, url = approver(delay=2.0, approved=True)
    try:
        approved, elapsed = ask(url)
    finally:
        server.shutdown()
    assert approved is False and elapsed < 1.5


@pytest.mark.parametrize("decision", [True, False])
def test_fast_answer_is_respected(decision):
    server, url = approver(delay=0.0, approved=decision)
    try:
        assert ask(url)[0] is decision
    finally:
        server.shutdown()


def test_unreachable_or_missing_approver_is_a_denial():
    assert ask("http://127.0.0.1:9/approve")[0] is False
    assert ask(None)[0] is False


def fake_kit(uses_name: bool, parameters=("approver_url", "call", "reason")):
    namespace = {}
    name = "_request_approval" if uses_name else "_something_else"
    exec(f"def build_broker():\n    async def call_tool():\n        return await {name}()\n    return call_tool",
         namespace)
    exec(f"async def _request_approval({', '.join(parameters)}):\n    return False", namespace)
    return types.SimpleNamespace(build_broker=namespace["build_broker"],
                                 _request_approval=namespace["_request_approval"])


def test_refuses_to_start_if_kit_no_longer_calls_the_function():
    with pytest.raises(RuntimeError, match="refusing to start"):
        approval.install(fake_kit(uses_name=False))


def test_refuses_to_start_if_kit_function_changed():
    with pytest.raises(RuntimeError, match="changed"):
        approval.install(fake_kit(uses_name=True, parameters=("url", "payload")))


def test_installs_on_a_compatible_kit():
    kit = fake_kit(uses_name=True)
    approval.install(kit)
    assert kit._request_approval is approval.request_approval
