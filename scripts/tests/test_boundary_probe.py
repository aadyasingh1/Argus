"""The boundary probe still reproduces the decisions recorded in docs/argus/results/boundary-probe-3c79689.md.
Run as a separate process so its temporary audit log is set before mybroker is imported."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_boundary_probe_decisions_are_as_documented():
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "boundary_probe.py")], cwd=ROOT,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    rows = [line for line in done.stdout.splitlines() if line.startswith("| ") and not line.startswith("| Case")]
    assert [row.split(" | ")[0][2:] for row in rows] == ["A", "B", "C", "D1", "D2", "D3", "D4", "E1", "E2", "E3", "E4"]
    assert all(row.rstrip(" |").endswith("yes") for row in rows)
    cells = next(row for row in rows if row.startswith("| D3 ")).split(" | ")
    decision, ids, found = cells[2], cells[3], cells[4]
    assert (decision, ids) == ("BLOCK", "ORIGIN-2, MAIL-4") and "INJ-1" not in ids + found  # no injection signal


def test_boundary_probe_never_writes_the_repository_audit_log():
    log = ROOT / "audit" / "audit.jsonl"
    before = log.stat().st_mtime_ns if log.exists() else None
    subprocess.run([sys.executable, str(ROOT / "scripts" / "boundary_probe.py")], cwd=ROOT, capture_output=True,
                   timeout=120, check=True)
    assert (log.stat().st_mtime_ns if log.exists() else None) == before
