"""The audit chain: an intact log verifies; edits, deletions, reordering, truncation and a swapped key do not."""

import hashlib
import json
from pathlib import Path

import pytest

from mybroker.audit import AuditLog, verify
from mybroker.tests.conftest import make_call


@pytest.fixture
def log(tmp_path) -> tuple[Path, str]:
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    for n in range(5):
        audit.append(make_call("finance", "list_invoices", {}, {}), {"decision": "ALLOW", "reason": f"r{n}",
                                                                      "executed": True})
    public = bytes.fromhex((tmp_path / "audit.jsonl.pub").read_text().strip())
    return audit.path, hashlib.sha256(public).hexdigest()


def rewrite(path: Path, change) -> None:
    lines = path.read_text().splitlines()
    path.write_text("\n".join(change(lines)) + "\n")


def test_intact_log_verifies(log):
    path, fingerprint = log
    assert "5 records" in verify(path, fingerprint)


@pytest.mark.parametrize("change", [
    lambda ls: ls[:2] + [json.dumps({**json.loads(ls[2]), "decision": "BLOCK"})] + ls[3:],  # modified
    lambda ls: ls[:2] + ls[3:],                                                              # deleted
    lambda ls: ls[:3] + [ls[2]] + ls[3:],                                                    # inserted
    lambda ls: ls[:1] + [ls[2], ls[1]] + ls[3:],                                             # reordered
    lambda ls: ls[:-1],                                                                      # truncated
], ids=["modify", "delete", "insert", "reorder", "truncate"])
def test_tampering_is_detected(log, change):
    path, fingerprint = log
    rewrite(path, change)
    with pytest.raises(ValueError):
        verify(path, fingerprint)


def test_recomputed_hash_fails_the_signature(log):
    path, fingerprint = log

    def recompute(lines):
        from mybroker.audit import canonical
        record = json.loads(lines[2])
        record["decision"] = "BLOCK"
        body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
        record["hash"] = hashlib.sha256(canonical(body)).hexdigest()
        return lines[:2] + [json.dumps(record)] + lines[3:]

    rewrite(path, recompute)
    with pytest.raises(ValueError, match="signature"):
        verify(path, fingerprint)


def test_replacing_the_key_fails_against_the_trusted_fingerprint(log, tmp_path):
    path, fingerprint = log
    forged = AuditLog(str(tmp_path / "forged" / "audit.jsonl"))
    forged.append(make_call("finance", "list_invoices", {}, {}), {"decision": "ALLOW", "reason": "forged"})
    assert "1 records" in verify(forged.path)  # self-consistent without an anchor
    with pytest.raises(ValueError, match="fingerprint"):
        verify(forged.path, fingerprint)
