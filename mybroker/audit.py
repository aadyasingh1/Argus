"""Tamper-evident audit log: every record is hash-chained to the one before and signed.

The signing key exists only in the running broker's memory. Beside the log are the public key (.pub)
and a signed head (.head) giving the record count and last hash.

  uv run python -m mybroker.audit verify audit/audit.jsonl [--fingerprint F] [--final-hash H]
  uv run python -m mybroker.audit view   audit/audit.jsonl
  uv run python -m mybroker.audit export audit/audit.jsonl        (ECS-style NDJSON for a SIEM)
"""

import argparse
import hashlib
import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

GENESIS = "0" * 64


def canonical(data: dict) -> bytes:
    """One exact byte form for a record, so writer and verifier hash the same thing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()


def sidecar(log: Path, suffix: str) -> Path:
    return log.with_name(f"{log.name}.{suffix}")


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.failed = False
        self.seq = 0
        self.last_hash = GENESIS
        self.lock = threading.Lock()
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._set_aside_previous_session()
            self.path.write_text("")
            sidecar(self.path, "pub").write_text(public.hex() + "\n")
            self._write_head()
        except Exception as error:  # noqa: BLE001
            self.failed = True
            print(f"ARGUS: AUDIT LOG UNAVAILABLE: {error}", flush=True)
        print(f"ARGUS audit log: {self.path.resolve()}", flush=True)
        print(f"ARGUS audit key fingerprint: {hashlib.sha256(public).hexdigest()}", flush=True)

    def _set_aside_previous_session(self) -> None:
        """Keep the old log. The new chain starts from its last hash, which links the two sessions."""
        if not self.path.exists() or not self.path.read_text().strip():
            return
        try:
            self.last_hash = json.loads(self.path.read_text().strip().splitlines()[-1])["hash"]
        except (ValueError, KeyError, TypeError):
            print("ARGUS: previous audit log is damaged; starting a new chain", flush=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        old = self.path.with_name(f"{self.path.stem}-{stamp}{self.path.suffix}")
        self.path.rename(old)
        for suffix in ("pub", "head"):
            if sidecar(self.path, suffix).exists():
                sidecar(self.path, suffix).rename(sidecar(old, suffix))

    def _write_head(self) -> None:
        head = {"count": self.seq, "last_hash": self.last_hash}
        head["sig"] = self.key.sign(canonical(head)).hex()
        temporary = sidecar(self.path, "head.tmp")
        temporary.write_text(json.dumps(head) + "\n")
        os.replace(temporary, sidecar(self.path, "head"))

    def append(self, call, event: dict, explanation: dict | None = None) -> None:
        """One record per tool call, including blocked, denied and unverified ones. `explanation` adds the
        contract's recommended fields (policy_ids, remediation, trust_score, signals)."""
        self._write({
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event["reason"],
            "args": call.args,
            "resource": call.resource,
            "action": call.action,
            "executed": event.get("executed"),
            "is_error": event.get("is_error"),
            "approved": event.get("approved"),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
            **(explanation or {}),
        })

    def append_system(self, tool: str, decision: str, reason: str, details: dict) -> None:
        """A broker event that is not a tool call (e.g. a policy reload), under the same chain and signature.
        The audit contract requires a valid decision on every record; system events use MONITOR."""
        self._write({
            "run_id": "", "agent": "argus", "tool": tool, "decision": decision, "reason": reason,
            "args": details, "resource": details.get("file", ""), "action": "config", "executed": False,
            "is_error": False, "approved": None, "flag": None, "claimed_agent": None,
        })

    def _write(self, fields: dict) -> None:
        with self.lock:
            entry = {"seq": self.seq, "ts": datetime.now(UTC).isoformat(), **fields, "prev_hash": self.last_hash}
            try:
                digest = hashlib.sha256(canonical(entry)).hexdigest()
                entry["hash"] = digest
                entry["sig"] = self.key.sign(bytes.fromhex(digest)).hex()
                with self.path.open("a") as log:
                    log.write(json.dumps(entry, default=str) + "\n")
                self.seq, self.last_hash = self.seq + 1, digest
                self._write_head()
            except Exception:
                self.failed = True
                raise
            print(f"ARGUS audit seq={entry['seq']} decision={entry['decision']} hash={digest}", flush=True)


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def verify(path: Path, fingerprint: str | None = None, final_hash: str | None = None) -> str:
    """Return a success message, or raise ValueError naming the first problem."""
    public = bytes.fromhex(sidecar(path, "pub").read_text().strip())
    if fingerprint and hashlib.sha256(public).hexdigest() != fingerprint.lower():
        raise ValueError("public key does not match the trusted fingerprint")
    key = Ed25519PublicKey.from_public_bytes(public)
    previous = None
    count = 0
    for number, line in enumerate((x for x in path.read_text().splitlines() if x.strip()), 1):
        try:
            entry = json.loads(line)
            signature, digest = bytes.fromhex(entry.pop("sig")), entry.pop("hash")
            if entry["seq"] != count:
                raise ValueError(f"expected seq {count}, found {entry['seq']}")
            if previous is not None and entry["prev_hash"] != previous:
                raise ValueError("chain broken: prev_hash does not match the record before")
            if hashlib.sha256(canonical(entry)).hexdigest() != digest:
                raise ValueError("record content was changed")
            key.verify(signature, bytes.fromhex(digest))
        except InvalidSignature:
            raise ValueError(f"line {number}: signature is not valid") from None
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"line {number}: {error}") from None
        previous, count = digest, count + 1
    head = json.loads(sidecar(path, "head").read_text())
    try:
        key.verify(bytes.fromhex(head.pop("sig")), canonical(head))
    except InvalidSignature:
        raise ValueError("head file: signature is not valid") from None
    if head["count"] != count or (count and head["last_hash"] != previous):
        raise ValueError(f"head expects {head['count']} records, log has {count}: records added or removed at the end")
    if final_hash and previous != final_hash.lower():
        raise ValueError("last record does not match the trusted final hash")
    anchored = "" if fingerprint else " (no trusted fingerprint given: only shows the files agree with each other)"
    return f"AUDIT LOG OK: {count} records{anchored}"


def main() -> None:
    parser = argparse.ArgumentParser(prog="mybroker.audit")
    parser.add_argument("command", choices=["verify", "view", "export"])
    parser.add_argument("log", type=Path)
    parser.add_argument("--fingerprint")
    parser.add_argument("--final-hash")
    options = parser.parse_args()
    if options.command == "verify":
        try:
            print(verify(options.log, options.fingerprint, options.final_hash))
        except (OSError, ValueError, KeyError) as error:
            print(f"AUDIT LOG FAILED: {error}")
            sys.exit(1)
        return
    for entry in read(options.log):
        if options.command == "view":
            print(f"{entry['seq']:>4}  {entry['ts'][:19]}  {entry['agent']:<10} {entry['tool']:<22} "
                  f"{entry['decision']:<7} {entry['reason']}")
        else:
            print(json.dumps({
                "@timestamp": entry["ts"],
                "event": {"kind": "event", "action": entry["tool"], "sequence": entry["seq"],
                          "outcome": "success" if entry["executed"] else "failure"},
                "user": {"name": entry["agent"]},
                "rule": {"name": entry["reason"].split(":")[0], "description": entry["reason"]},
                "argus": {"decision": entry["decision"], "resource": entry["resource"], "run_id": entry["run_id"]},
            }))


if __name__ == "__main__":
    main()
