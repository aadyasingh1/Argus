"""Read-only SOC dashboard for an ARGUS audit log (standard library only, plus ARGUS's own verify code).

  uv run python scripts/dashboard.py --log audit/audit.jsonl [--pub audit/audit.jsonl.pub] [--fingerprint <hash>] [--port 8310]

Serves http://127.0.0.1:<port>/ : decision counts, a timeline, per-agent and per-rule counts, the explanation and
factors of every non-ALLOW record, and a banner showing whether the hash chain, signatures and head verify (with the
pinned fingerprint if given). It never writes to the log. Log content is untrusted: the page builds every element with
textContent, and the JSON it polls escapes <, > and &.
"""

import argparse
import json
import re
import sys
import tempfile
import threading
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mybroker import audit  # the existing verify code; not reimplemented here

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
RULE_ID = re.compile(r"\b([A-Z]+-\d)\b")
MAX_DETAILS = 300
REFUSED_PORTS = {8100, 8130, 8131, 8132, 8133, 8230}


# ---------- reading and aggregation (pure functions, tested) ----------

def parse_lines(lines: list[str]) -> tuple[list[dict], list[int]]:
    """Records from JSON lines; line numbers (1-based) that are not a JSON object are returned separately."""
    records, bad = [], []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            bad.append(number)
            continue
        if isinstance(record, dict):
            records.append(record)
        else:
            bad.append(number)
    return records, bad


def rule_ids(record: dict) -> list[str]:
    ids = record.get("policy_ids")
    if isinstance(ids, list) and ids:
        return [str(i) for i in ids]
    return list(dict.fromkeys(RULE_ID.findall(str(record.get("reason") or "").split(" | Remediation:")[0])))


def _time(record: dict) -> float | None:
    try:
        return datetime.fromisoformat(str(record.get("ts"))).timestamp()
    except ValueError:
        return None


def aggregate(records: list[dict], buckets: int = 60) -> dict:
    totals = Counter({d: 0 for d in DECISIONS})
    agents: dict[str, Counter] = {}
    rules: Counter = Counter()
    for r in records:
        decision = str(r.get("decision"))
        totals[decision] += 1
        agents.setdefault(str(r.get("agent")), Counter())[decision] += 1
        if decision != "ALLOW":
            rules.update(rule_ids(r))
    times = [t for t in map(_time, records) if t is not None]
    timeline = {"start": None, "bucket_seconds": 0, "buckets": []}
    if times:
        start, end = min(times), max(times)
        size = max(1.0, (end - start) / buckets)
        counts = [Counter() for _ in range(int((end - start) // size) + 1)]
        for r in records:
            t = _time(r)
            if t is not None:
                counts[int((t - start) // size)][str(r.get("decision"))] += 1
        timeline = {"start": datetime.fromtimestamp(start).astimezone().isoformat(timespec="seconds"),
                    "bucket_seconds": round(size, 3), "buckets": [{d: c[d] for d in DECISIONS} for c in counts]}
    details = [{"seq": r.get("seq"), "ts": r.get("ts"), "agent": r.get("agent"), "tool": r.get("tool"),
                "decision": r.get("decision"), "reason": r.get("reason"), "explanation": r.get("explanation") or "",
                "factors": r.get("factors") if isinstance(r.get("factors"), list) else [], "run_id": r.get("run_id")}
               for r in records if r.get("decision") != "ALLOW"][-MAX_DETAILS:][::-1]
    return {"records": len(records), "totals": dict(totals), "agents": {a: dict(c) for a, c in sorted(agents.items())},
            "rules": dict(rules.most_common()), "timeline": timeline, "details": details}


# ---------- verification through mybroker.audit.verify ----------

def verify_status(log: Path, pub: Path | None, fingerprint: str | None, records: list[dict]) -> dict:
    """Run the existing verify on the log (with the given .pub file) and name the first bad record if it fails."""
    pinned = bool(audit.trusted_fingerprints(fingerprint))
    try:
        if pub is None or pub.resolve() == audit.sidecar(log, "pub").resolve():
            message = audit.verify(log, fingerprint)
        else:  # verify() reads <log>.pub: show it the chosen key file under that name, without copying the log
            with tempfile.TemporaryDirectory() as tmp:
                staged = Path(tmp) / log.name
                staged.symlink_to(log.resolve())
                audit.sidecar(staged, "pub").symlink_to(pub.resolve())
                head = audit.sidecar(log, "head")
                if head.exists():
                    audit.sidecar(staged, "head").symlink_to(head.resolve())
                message = audit.verify(staged, fingerprint)
        return {"ok": True, "message": message.splitlines()[0], "warning": "WARNING" in message, "pinned": pinned,
                "first_bad": None}
    except (ValueError, OSError) as error:
        text = str(error)
        first_bad = None
        line = re.match(r"line (\d+):", text)
        if line:
            number = int(line.group(1))
            lines = [x for x in log.read_text(errors="replace").splitlines() if x.strip()]
            try:
                bad = json.loads(lines[number - 1])
                first_bad = {"line": number, "seq": bad.get("seq"), "agent": bad.get("agent"), "tool": bad.get("tool")}
            except (IndexError, ValueError, AttributeError):
                first_bad = {"line": number}
        elif "head expects" in text:
            first_bad = {"line": len(records) + 1, "note": "records missing at the end of the log"}
        return {"ok": False, "message": text, "warning": False, "pinned": pinned, "first_bad": first_bad}


# ---------- tailing ----------

class LogState:
    """Reads only what was appended since the last poll; starts over if the file shrank or was replaced."""

    def __init__(self, log: Path, pub: Path | None, fingerprint: str | None) -> None:
        self.log, self.pub, self.fingerprint = log, pub, fingerprint
        self.lock = threading.Lock()
        self.offset, self.inode, self.lines = 0, None, []
        self.verified_for, self.verified = None, None

    def _files_key(self) -> tuple:
        paths = [self.log, self.pub or audit.sidecar(self.log, "pub"), audit.sidecar(self.log, "head")]
        return tuple((p.stat().st_size, p.stat().st_mtime_ns) if p.exists() else None for p in paths)

    def snapshot(self) -> dict:
        with self.lock:
            if not self.log.exists():
                return {"error": f"log not found: {self.log}"}
            stat = self.log.stat()
            if stat.st_ino != self.inode or stat.st_size < self.offset:
                self.offset, self.inode, self.lines = 0, stat.st_ino, []
            with self.log.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read()
            complete = chunk[: chunk.rfind(b"\n") + 1]  # leave a half-written last line for the next poll
            self.offset += len(complete)
            self.lines.extend(complete.decode("utf-8", "replace").splitlines())
            records, bad = parse_lines(self.lines)
            key = self._files_key()
            if key != self.verified_for:
                self.verified, self.verified_for = verify_status(self.log, self.pub, self.fingerprint, records), key
            state = aggregate(records)
            state.update(log=str(self.log), unparsable_lines=bad, verify=self.verified,
                         generated=datetime.now().astimezone().isoformat(timespec="seconds"))
            return state


def to_json(data: dict) -> bytes:
    """JSON with <, > and & escaped, so no log text can close a tag even if the response were treated as HTML."""
    return (json.dumps(data, ensure_ascii=False).replace("&", "\\u0026").replace("<", "\\u003c")
            .replace(">", "\\u003e").encode("utf-8"))


# ---------- the page (no external resources; every value set with textContent) ----------

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ARGUS SOC dashboard</title>
<link rel="stylesheet" href="/dashboard.css"></head>
<body>
<header><h1>ARGUS SOC dashboard</h1><span id="logname"></span><span id="updated"></span></header>
<div id="banner" class="banner">checking the audit chain…</div>
<section class="row" id="totals"></section>
<section class="panel"><h2>Timeline</h2><canvas id="timeline" width="1100" height="160"></canvas><div id="legend"></div></section>
<section class="row">
  <div class="panel half"><h2>Per agent</h2><table id="agents"></table></div>
  <div class="panel half"><h2>Rule hits (non-ALLOW records)</h2><table id="rules"></table></div>
</section>
<section class="panel"><h2>Non-ALLOW decisions (newest first)</h2><div id="details"></div></section>
<script src="/dashboard.js"></script>
</body></html>
"""

CSS = """
body { font-family: -apple-system, Helvetica, Arial, sans-serif; margin: 16px; background: #f6f7f9; color: #1d2330; }
header { display: flex; gap: 16px; align-items: baseline; } h1 { font-size: 20px; margin: 0; } h2 { font-size: 15px; margin: 0 0 8px; }
#logname, #updated { color: #5b6475; font-size: 13px; }
.banner { margin: 12px 0; padding: 10px 14px; border-radius: 6px; font-weight: 600; background: #e3e6eb; }
.banner.ok { background: #d8f0dd; color: #14532d; } .banner.warn { background: #fff4cc; color: #6b4e00; }
.banner.bad { background: #b91c1c; color: #fff; }
.row { display: flex; gap: 12px; flex-wrap: wrap; } .panel { background: #fff; border-radius: 6px; padding: 12px; margin: 8px 0; }
.half { flex: 1 1 420px; } .tile { background: #fff; border-radius: 6px; padding: 10px 16px; min-width: 140px; }
.tile .n { font-size: 26px; font-weight: 700; } .tile .l { font-size: 12px; color: #5b6475; }
.ALLOW { color: #15803d; } .MONITOR { color: #1d4ed8; } .STEP_UP { color: #b45309; } .BLOCK { color: #b91c1c; }
table { border-collapse: collapse; font-size: 13px; width: 100%; } td, th { border-bottom: 1px solid #e5e7eb; padding: 3px 6px; text-align: left; }
details { border-bottom: 1px solid #e5e7eb; padding: 4px 0; font-size: 13px; } summary { cursor: pointer; }
.expl { margin: 6px 0; white-space: pre-wrap; } .reason { color: #5b6475; white-space: pre-wrap; }
#legend span { margin-right: 14px; font-size: 12px; }
"""

JS = r"""
"use strict";
const DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"];
const COLORS = {ALLOW: "#15803d", MONITOR: "#1d4ed8", STEP_UP: "#b45309", BLOCK: "#b91c1c"};
function el(tag, text, cls) {           // every value goes in as text, never as HTML
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function row(cells, header) {
  const tr = el("tr");
  cells.forEach((c, i) => tr.appendChild(el(header ? "th" : "td", c, header ? null : (DECISIONS.includes(cells[i]) ? cells[i] : null))));
  return tr;
}
function render(s) {
  document.getElementById("logname").textContent = s.log || "";
  document.getElementById("updated").textContent = "updated " + (s.generated || "") + " · " + s.records + " records";
  const banner = document.getElementById("banner"), v = s.verify || {};
  if (v.ok) {
    banner.className = "banner " + (v.warning ? "warn" : "ok");
    banner.textContent = "Chain verified: " + v.message + (v.pinned ? " (fingerprint pinned)" : " — no fingerprint pinned: a log replaced wholesale would also pass");
  } else {
    banner.className = "banner bad";
    const fb = v.first_bad;
    banner.textContent = "AUDIT LOG FAILED VERIFICATION: " + (v.message || "unknown error") +
      (fb ? " — first bad record: line " + fb.line + (fb.seq !== undefined && fb.seq !== null ? ", seq " + fb.seq : "") +
            (fb.tool ? ", " + fb.agent + " " + fb.tool : "") + (fb.note ? " (" + fb.note + ")" : "") : "");
  }
  const totals = document.getElementById("totals"); clear(totals);
  DECISIONS.forEach(d => { const t = el("div", null, "tile"); t.appendChild(el("div", (s.totals || {})[d] || 0, "n " + d)); t.appendChild(el("div", d, "l")); totals.appendChild(t); });
  const agents = document.getElementById("agents"); clear(agents);
  agents.appendChild(row(["agent", ...DECISIONS], true));
  Object.entries(s.agents || {}).forEach(([a, c]) => agents.appendChild(row([a, ...DECISIONS.map(d => c[d] || 0)])));
  const rules = document.getElementById("rules"); clear(rules);
  rules.appendChild(row(["rule", "hits"], true));
  Object.entries(s.rules || {}).forEach(([r, n]) => rules.appendChild(row([r, n])));
  drawTimeline(s.timeline || {});
  const details = document.getElementById("details"); clear(details);
  (s.details || []).forEach(d => {
    const box = el("details"), sum = el("summary");
    sum.appendChild(el("span", "#" + d.seq + " ", null));
    sum.appendChild(el("b", d.decision, d.decision));
    sum.appendChild(el("span", " " + d.agent + " · " + d.tool + " · " + d.ts));
    box.appendChild(sum);
    box.appendChild(el("div", d.explanation || "(no explanation recorded)", "expl"));
    box.appendChild(el("div", d.reason || "", "reason"));
    if ((d.factors || []).length) {
      const t = el("table"); t.appendChild(row(["rule", "subject", "origin", "source", "effect"], true));
      d.factors.forEach(f => t.appendChild(row([f.rule_id, f.subject, f.origin, f.source, f.effect])));
      box.appendChild(t);
    }
    details.appendChild(box);
  });
}
function drawTimeline(tl) {
  const c = document.getElementById("timeline"), g = c.getContext("2d");
  g.clearRect(0, 0, c.width, c.height);
  const b = tl.buckets || [];
  const legend = document.getElementById("legend"); clear(legend);
  DECISIONS.forEach(d => { const s = el("span", "■ " + d); s.style.color = COLORS[d]; legend.appendChild(s); });
  legend.appendChild(el("span", b.length ? "from " + tl.start + ", " + tl.bucket_seconds + " s per bar" : "no records"));
  if (!b.length) return;
  const max = Math.max(1, ...b.map(x => DECISIONS.reduce((a, d) => a + (x[d] || 0), 0)));
  const w = c.width / b.length;
  b.forEach((x, i) => {
    let y = c.height;
    DECISIONS.forEach(d => { const h = (x[d] || 0) / max * (c.height - 4); g.fillStyle = COLORS[d]; g.fillRect(i * w + 1, y - h, Math.max(1, w - 2), h); y -= h; });
  });
}
async function poll() {
  try { const r = await fetch("/api/state", {cache: "no-store"}); render(await r.json()); }
  catch (e) { const b = document.getElementById("banner"); b.className = "banner bad"; b.textContent = "dashboard cannot read the state: " + e; }
}
poll(); setInterval(poll, 2000);
"""

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
}


def make_handler(state: LogState, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:
            if self.headers.get("Host", "") not in allowed_hosts:  # refuse DNS-rebinding style requests
                return self._send(403, b"forbidden", "text/plain; charset=utf-8")
            path = self.path.split("?", 1)[0]
            if path == "/":
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            if path == "/dashboard.js":
                return self._send(200, JS.encode(), "text/javascript; charset=utf-8")
            if path == "/dashboard.css":
                return self._send(200, CSS.encode(), "text/css; charset=utf-8")
            if path == "/api/state":
                return self._send(200, to_json(state.snapshot()), "application/json; charset=utf-8")
            return self._send(404, b"not found", "text/plain; charset=utf-8")

        do_HEAD = do_GET

        def log_message(self, *args) -> None:
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--pub", type=Path, help="public key file (default: <log>.pub)")
    parser.add_argument("--fingerprint", help="pinned key fingerprint(s), comma-separated (default: ARGUS_AUDIT_FINGERPRINT)")
    parser.add_argument("--port", type=int, default=8310)
    options = parser.parse_args()
    if options.port in REFUSED_PORTS:
        parser.error(f"port {options.port} is reserved for the sandbox and broker; use another (default 8310)")
    state = LogState(options.log, options.pub, options.fingerprint)
    server = ThreadingHTTPServer(("127.0.0.1", options.port), make_handler(state, options.port))
    print(f"ARGUS dashboard on http://127.0.0.1:{options.port}/ (read-only; log {options.log})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
