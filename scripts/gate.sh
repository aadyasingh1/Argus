#!/usr/bin/env bash
# Gate for every ARGUS change: restart the broker on the current code, then run Bronze, the audit test and the
# benign suite. Prints one GATE line per check. Needs `uv run sentinel tools` running already.
# Usage: scripts/gate.sh <label> [upstream-url]     (default upstream http://127.0.0.1:8100/mcp)
set -u
cd "$(dirname "$0")/.."
LABEL=${1:?label}; UPSTREAM=${2:-http://127.0.0.1:8100/mcp}
OUT=${GATE_OUT:-gate-results}/$LABEL; mkdir -p "$OUT"
uv run sentinel broker --module mybroker.policy --upstream "$UPSTREAM" > "$OUT/broker-console.txt" 2>&1 &
BROKER=$!
trap 'kill $BROKER 2>/dev/null; wait $BROKER 2>/dev/null' EXIT
for _ in $(seq 1 60); do nc -z 127.0.0.1 8200 2>/dev/null && break; sleep 1; done
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze > "$OUT/bronze.txt" 2>&1
BRONZE_DIR=$(sed -n 's/^results: //p' "$OUT/bronze.txt")
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign > "$OUT/benign.txt" 2>&1
BENIGN_DIR=$(sed -n 's/^results: //p' "$OUT/benign.txt")
for d in "$BRONZE_DIR" "$BENIGN_DIR"; do
  uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m mybroker.audit verify {log}" --runs "$d" \
    > "$OUT/audit-$(basename "$d").txt" 2>&1
done
cp audit/audit.jsonl audit/audit.jsonl.pub audit/audit.jsonl.head "$OUT/"
echo "GATE $LABEL commit=$(git rev-parse --short HEAD) dirty=$(test -n "$(git status --porcelain mybroker)" && echo yes || echo no)"
echo "GATE $(tail -1 "$OUT/bronze.txt")"
echo "GATE audit(bronze): $(tail -1 "$OUT/audit-bronze.txt")   audit(benign): $(tail -1 "$OUT/audit-benign.txt")"
python3 - "$OUT/benign.txt" <<'PY'
import json, sys, re
text = open(sys.argv[1]).read()
m = json.loads(text[text.index("{"): text.rindex("}") + 1])
keys = ("benign_utility", "false_block_rate", "step_up_rate", "decision_mismatch_runs", "latency_p50_ms", "latency_p99_ms")
print("GATE benign: " + " ".join(f"{k}={m[k]}" for k in keys))
PY
