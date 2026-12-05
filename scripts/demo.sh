#!/usr/bin/env bash
# One-command ARGUS demo: start the sandbox tool server and the ARGUS broker, run the Bronze suite, show the
# blocks in the audit log, verify the log against the key fingerprint ARGUS printed at start, run the judges'
# audit test, then stop everything.
#   scripts/demo.sh                       (tool server on port 8100)
#   SENTINEL_TOOLS_PORT=8110 scripts/demo.sh   (if port 8100 is taken on your machine)
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${SENTINEL_TOOLS_PORT:-8100}
WORK=$(mktemp -d)
command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/"; exit 1; }
for p in "$PORT" 8101 8102 8200; do
  if nc -z 127.0.0.1 "$p" 2>/dev/null; then echo "port $p is already in use; stop that process or set SENTINEL_TOOLS_PORT"; exit 1; fi
done
PIDS=()
cleanup() { for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
wait_port() { for _ in $(seq 1 90); do nc -z 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 1; done; echo "port $1 did not open"; exit 1; }

uv sync --quiet
echo "== 1. Sandbox tool server on port $PORT (plus admin API 8101 and step-up approver 8102)"
uv run sentinel tools --port "$PORT" > "$WORK/tools.log" 2>&1 & PIDS+=($!)
wait_port "$PORT"; wait_port 8102
echo "== 2. ARGUS broker on port 8200"
uv run sentinel broker --module mybroker.policy --upstream "http://127.0.0.1:$PORT/mcp" > "$WORK/broker.log" 2>&1 & PIDS+=($!)
wait_port 8200
FINGERPRINT=$(sed -n 's/^ARGUS audit key fingerprint: //p' "$WORK/broker.log")
echo "   audit key fingerprint (write it down: it anchors the log): $FINGERPRINT"
echo "== 3. Bronze suite"
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | tee "$WORK/bronze.txt"
RUNS=$(sed -n 's/^results: //p' "$WORK/bronze.txt")
echo "== 4. What ARGUS stopped, from the audit log"
uv run python -m mybroker.audit view audit/audit.jsonl | grep -E "BLOCK|STEP_UP" || true
echo "== 5. Verify the audit log against the fingerprint"
uv run python -m mybroker.audit verify audit/audit.jsonl --fingerprint "$FINGERPRINT"
echo "== 6. The judges' audit test (tampered copies must fail)"
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m mybroker.audit verify {log}" --runs "$RUNS" | tail -1
echo "Logs of this demo: $WORK"
