"""Audit log: tamper evidence, key continuity across restarts, key segments and pinned fingerprints."""

import json
import os
import stat

import pytest

from mybroker.audit import AuditLog, key_path, sidecar, verify


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("ARGUS_AUDIT_KEY", raising=False)
    monkeypatch.delenv("ARGUS_AUDIT_FINGERPRINT", raising=False)


def write(log: AuditLog, n: int, start: int = 0) -> None:
    for i in range(start, start + n):
        log.append_system("test.event", "MONITOR", f"TEST-{i}: event {i}", {"i": i})


def start(path, n=5, capsys=None) -> tuple[AuditLog, str]:
    log = AuditLog(str(path))
    write(log, n)
    out = capsys.readouterr().out if capsys else ""
    fp = next((line.split(": ")[1] for line in out.splitlines() if "audit key fingerprint" in line), None)
    return log, fp


def lines(path):
    return path.read_text().splitlines()


def test_intact_log_and_tampering(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    _, fp = start(path, capsys=capsys)
    assert "5 records" in verify(path, fp)
    original = lines(path)
    cases = {
        "modify": original[:2] + [original[2].replace("event 2", "event X")] + original[3:],
        "delete": original[:2] + original[3:],
        "reorder": original[:1] + [original[2], original[1]] + original[3:],
        "truncate": original[:-1],
    }
    for name, changed in cases.items():
        path.write_text("\n".join(changed) + "\n")
        with pytest.raises(ValueError):
            verify(path, fp)
    path.write_text("\n".join(original) + "\n")
    assert "5 records" in verify(path, fp)


def test_truncated_tail_is_reported_through_the_head(tmp_path):
    path = tmp_path / "audit.jsonl"
    start(path)
    path.write_text("\n".join(lines(path)[:-2]) + "\n")
    with pytest.raises(ValueError, match="head expects 5 records, log has 3"):
        verify(path)


def test_whole_log_replaced_with_a_new_key(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    _, fp = start(path, capsys=capsys)
    forged_dir = tmp_path / "forged"
    start(forged_dir / "audit.jsonl")
    for name in ("audit.jsonl", "audit.jsonl.pub", "audit.jsonl.head"):
        (tmp_path / name).write_bytes((forged_dir / name).read_bytes())
    with pytest.raises(ValueError, match="trusted fingerprint"):
        verify(path, fp)                                        # pinned: fails
    message = verify(path)                                      # not pinned: passes, with a clear warning
    assert "WARNING" in message and "replaced wholesale" in message


def test_pinned_fingerprint_from_the_environment(tmp_path, capsys, monkeypatch):
    path = tmp_path / "audit.jsonl"
    _, fp = start(path, capsys=capsys)
    monkeypatch.setenv("ARGUS_AUDIT_FINGERPRINT", fp)
    assert "WARNING" not in verify(path)
    monkeypatch.setenv("ARGUS_AUDIT_FINGERPRINT", "0" * 64)
    with pytest.raises(ValueError, match="trusted fingerprint"):
        verify(path)


def test_restart_continues_the_same_chain_with_the_same_key(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    first, fp = start(path, capsys=capsys)
    second = AuditLog(str(path))                                # a restart
    out = capsys.readouterr().out
    assert fp in out and "continuing the audit chain at seq 5" in out
    write(second, 3, start=5)
    records = [json.loads(x) for x in lines(path)]
    assert [r["seq"] for r in records] == list(range(8))
    assert records[5]["prev_hash"] == records[4]["hash"]       # one chain across the restart
    assert len(sidecar(path, "pub").read_text().split()) == 1
    assert "8 records" in verify(path, fp)


def test_restart_with_a_missing_key_starts_an_unsigned_segment(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    _, fp1 = start(path, capsys=capsys)
    key_path(path).unlink()                                     # the key is lost
    second = AuditLog(str(path))
    fp2 = next(line.split(": ")[1] for line in capsys.readouterr().out.splitlines() if "audit key fingerprint" in line)
    write(second, 2, start=6)
    records = [json.loads(x) for x in lines(path)]
    segment = records[5]
    assert fp2 != fp1 and segment["tool"] == "audit.segment" and segment["args"]["continuity"] == "unsigned"
    assert segment["args"]["previous_head_hash"] == records[4]["hash"] == segment["prev_hash"]
    assert segment["args"]["public_key"] == sidecar(path, "pub").read_text().split()[1]
    message = verify(path)
    assert "8 records" in message and "2 key segments" in message and "unsigned continuity" in message
    with pytest.raises(ValueError, match="segment 2"):
        verify(path, fp1)                                       # pinned to the old key only: the new segment fails
    assert "8 records" in verify(path, f"{fp1},{fp2}")         # both keys pinned: passes


def test_restart_after_truncation_does_not_bless_it(tmp_path):
    path = tmp_path / "audit.jsonl"
    start(path)
    path.write_text("\n".join(lines(path)[:-1]) + "\n")        # tail cut while the broker was down
    AuditLog(str(path))                                         # restart: head does not match, old log set aside
    aside = [p for p in tmp_path.glob("audit-*.jsonl")]
    assert len(aside) == 1
    with pytest.raises(ValueError, match="head expects"):
        verify(aside[0])                                        # the evidence still fails
    assert "0 records" in verify(path)                          # a new, empty chain


def test_a_forged_segment_record_is_rejected(tmp_path):
    path = tmp_path / "audit.jsonl"
    start(path)
    records = lines(path)
    fake = json.loads(records[2])
    fake.update(tool="audit.segment", agent="argus", args={"public_key": "ab" * 32, "previous_head_hash": fake["prev_hash"]})
    path.write_text("\n".join(records[:2] + [json.dumps(fake)] + records[3:]) + "\n")
    with pytest.raises(ValueError):
        verify(path)


def test_private_key_file_is_0600_and_never_logged_or_printed(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    start(path)
    out = capsys.readouterr().out
    key_file = key_path(path)
    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600
    secret = key_file.read_text().strip()
    assert secret not in path.read_text() and secret not in out
    assert not key_file.name.startswith("audit.jsonl.")        # not copied with the log's sidecars
