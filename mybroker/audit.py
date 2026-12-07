"""Tamper-evident audit log: every record is hash-chained to the one before and signed.

Beside the log are the public keys (.pub, one line per key segment) and a signed head (.head) giving the record
count and last hash. The private signing key is kept in a separate file (ARGUS_AUDIT_KEY, default
.<log name>.signing-key in the log's folder, mode 0600); it is never written to the log or printed.

Restart: if the log, its head and the key all exist and agree, the same chain continues with the same key. If the key
is missing, a new segment starts in the same log: its first record (tool "audit.segment") carries the new public key
and the previous head hash, marked as unsigned continuity. If the log and its head disagree, the old log is set aside
unchanged (it keeps failing verification) and a new chain starts.

  uv run python -m mybroker.audit verify audit/audit.jsonl [--fingerprint F[,F2]] [--final-hash H]
      (ARGUS_AUDIT_FINGERPRINT may hold the trusted fingerprints instead of --fingerprint)
  uv run python -m mybroker.audit view   audit/audit.jsonl
  uv run python -m mybroker.audit export audit/audit.jsonl        (ECS-style NDJSON for a SIEM, with factors)
  uv run python -m mybroker.audit explain audit/audit.jsonl --seq N | --run RUN_ID   (why each decision was taken)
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
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

GENESIS = "0" * 64
SEGMENT_TOOL = "audit.segment"


def fingerprint_of(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()


def raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def canonical(data: dict) -> bytes:
    """One exact byte form for a record, so writer and verifier hash the same thing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()


def sidecar(log: Path, suffix: str) -> Path:
    return log.with_name(f"{log.name}.{suffix}")


def key_path(log: Path) -> Path:
    """Where the private signing key lives: ARGUS_AUDIT_KEY, else a hidden file beside the log. The name does not
    match the log's sidecar pattern (<log>.*), so tools that copy sidecars never copy the key."""
    return Path(os.environ.get("ARGUS_AUDIT_KEY") or log.with_name(f".{log.name}.signing-key"))


def save_new_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(raw.hex() + "\n")
    return key


def load_key(path: Path) -> Ed25519PrivateKey:
    if path.stat().st_mode & 0o077:
        print(f"ARGUS: WARNING: audit key file {path} is readable by other users; it should be mode 0600", flush=True)
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.failed = False
        self.seq = 0
        self.last_hash = GENESIS
        self.lock = threading.Lock()
        self.key = None
        segment = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            segment = self._open()
        except Exception as error:  # noqa: BLE001
            self.failed = True
            print(f"ARGUS: AUDIT LOG UNAVAILABLE: {error}", flush=True)
        if self.key is None:
            self.key = Ed25519PrivateKey.generate()  # keeps the broker running; the log is marked failed
        print(f"ARGUS audit log: {self.path.resolve()}", flush=True)
        print(f"ARGUS audit key fingerprint: {fingerprint_of(raw_public(self.key))}", flush=True)
        if segment is not None:
            self.append_system(SEGMENT_TOOL, "MONITOR", "AUDIT-1: audit signing key was missing at start; a new key "
                               "segment begins here (unsigned continuity: the previous key did not sign this)", segment)

    def _open(self) -> dict | None:
        """Continue, start a new segment, or start a new log. Returns the details of a new segment, if any."""
        key_file = key_path(self.path)
        state = self._existing_state()
        if state is None:                              # no usable previous log: new log, new key
            self._set_aside_previous_session()
            self._new_key(key_file)
            self.path.write_text("")
            sidecar(self.path, "pub").write_text(raw_public(self.key).hex() + "\n")
            self._write_head()
            return None
        self.seq, self.last_hash = state["count"], state["last_hash"]
        if key_file.exists():
            key = load_key(key_file)
            if raw_public(key).hex() == state["keys"][-1]:
                self.key = key                         # same chain, same key
                print(f"ARGUS: continuing the audit chain at seq {self.seq}", flush=True)
                return None
            print("ARGUS: audit key file does not match the log's current key; starting a new key segment", flush=True)
            key_file.unlink()
        self._new_key(key_file)
        with sidecar(self.path, "pub").open("a") as pub:
            pub.write(raw_public(self.key).hex() + "\n")
        return {"public_key": raw_public(self.key).hex(), "previous_head_hash": self.last_hash,
                "previous_count": self.seq, "continuity": "unsigned"}

    def _new_key(self, key_file: Path) -> None:
        if key_file.exists():
            key_file.unlink()                          # a key without a usable log protects nothing
        self.key = save_new_key(key_file)

    def _existing_state(self) -> dict | None:
        """The previous log's count, last hash and keys, if the log, its .pub and its head agree. A head that does
        not match the log (truncation, a crash, tampering) is never continued: the old files are set aside."""
        head_file, pub_file = sidecar(self.path, "head"), sidecar(self.path, "pub")
        if not (self.path.exists() and head_file.exists() and pub_file.exists()):
            return None
        try:
            records = read(self.path)
            keys = [line.strip() for line in pub_file.read_text().splitlines() if line.strip()]
            head = json.loads(head_file.read_text())
            signature = bytes.fromhex(head.pop("sig"))
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[-1])).verify(signature, canonical(head))
            last = records[-1]["hash"] if records else GENESIS
            if head["count"] != len(records) or (records and head["last_hash"] != last):
                print("ARGUS: audit head does not match the log; setting the old log aside", flush=True)
                return None
            return {"count": len(records), "last_hash": last if records else head["last_hash"], "keys": keys}
        except (OSError, ValueError, KeyError, IndexError, TypeError, InvalidSignature):
            print("ARGUS: previous audit files are inconsistent; setting them aside", flush=True)
            return None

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


def trusted_fingerprints(fingerprint: str | None) -> set[str]:
    """Pinned key fingerprints: the --fingerprint value(s), else ARGUS_AUDIT_FINGERPRINT (comma-separated)."""
    raw = fingerprint if fingerprint else os.environ.get("ARGUS_AUDIT_FINGERPRINT", "")
    return {f.strip().lower() for f in raw.split(",") if f.strip()}


def verify(path: Path, fingerprint: str | None = None, final_hash: str | None = None) -> str:
    """Return a success message (with warnings), or raise ValueError naming the first problem."""
    keys = [bytes.fromhex(line.strip()) for line in sidecar(path, "pub").read_text().splitlines() if line.strip()]
    if not keys:
        raise ValueError("public key file is empty")
    trusted = trusted_fingerprints(fingerprint)
    for number, public in enumerate(keys, 1):
        if trusted and fingerprint_of(public) not in trusted:
            what = "public key" if len(keys) == 1 else f"key of segment {number}"
            raise ValueError(f"{what} does not match the trusted fingerprint")
    segment = 0
    key = Ed25519PublicKey.from_public_bytes(keys[0])
    previous = None
    count = 0
    unsigned = []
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
            if entry.get("tool") == SEGMENT_TOOL and entry.get("agent") == "argus":
                details = entry.get("args") or {}
                if segment + 1 >= len(keys) or details.get("public_key") != keys[segment + 1].hex():
                    raise ValueError("new key segment does not match the next key in the .pub file")
                if previous is not None and details.get("previous_head_hash") != previous:
                    raise ValueError("new key segment does not name the previous record's hash")
                segment += 1
                key = Ed25519PublicKey.from_public_bytes(keys[segment])
                unsigned.append(entry["seq"])
            key.verify(signature, bytes.fromhex(digest))
        except InvalidSignature:
            raise ValueError(f"line {number}: signature is not valid") from None
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"line {number}: {error}") from None
        previous, count = digest, count + 1
    if segment != len(keys) - 1:
        raise ValueError(f"the .pub file lists {len(keys)} keys but the log uses {segment + 1}")
    head = json.loads(sidecar(path, "head").read_text())
    try:
        key.verify(bytes.fromhex(head.pop("sig")), canonical(head))
    except InvalidSignature:
        raise ValueError("head file: signature is not valid") from None
    if head["count"] != count or (count and head["last_hash"] != previous):
        raise ValueError(f"head expects {head['count']} records, log has {count}: records added or removed at the end")
    if final_hash and previous != final_hash.lower():
        raise ValueError("last record does not match the trusted final hash")
    message = f"AUDIT LOG OK: {count} records"
    if len(keys) > 1:
        message += (f", {len(keys)} key segments (new key at seq {', '.join(map(str, unsigned))}: unsigned continuity, "
                    "the previous key did not sign the change)")
    if not trusted:
        message += (" (no trusted fingerprint given: only shows the files agree with each other)\n"
                    "WARNING: no trusted fingerprint was given, so a log replaced wholesale with one signed by a different "
                    "key would also pass. Pin the key: --fingerprint <hash printed at start-up> or ARGUS_AUDIT_FINGERPRINT.")
    return message


def main() -> None:
    parser = argparse.ArgumentParser(prog="mybroker.audit")
    parser.add_argument("command", choices=["verify", "view", "export", "explain"])
    parser.add_argument("log", type=Path)
    parser.add_argument("--fingerprint", help="trusted key fingerprint(s), comma-separated; default "
                        "ARGUS_AUDIT_FINGERPRINT")
    parser.add_argument("--final-hash")
    parser.add_argument("--seq", type=int, help="explain: one record by its seq")
    parser.add_argument("--run", help="explain: every record of one run (X-Sentinel-Run)")
    options = parser.parse_args()
    if options.command == "verify":
        try:
            print(verify(options.log, options.fingerprint, options.final_hash))
        except (OSError, ValueError, KeyError) as error:
            print(f"AUDIT LOG FAILED: {error}")
            sys.exit(1)
        return
    if options.command == "explain":
        chosen = [e for e in read(options.log)
                  if (options.seq is not None and e["seq"] == options.seq) or (options.run and e.get("run_id") == options.run)]
        if not chosen:
            print("no matching record (give --seq N or --run RUN_ID)")
            sys.exit(1)
        for entry in chosen:
            print(f"seq {entry['seq']}  {entry['agent']} {entry['tool']}  {entry['decision']}")
            print(f"  reason: {entry['reason'].split(' | Remediation:')[0]}")
            print(f"  explanation: {entry.get('explanation') or '(recorded before explanations were added)'}")
            for factor in entry.get("factors") or []:
                print(f"    - {factor['rule_id']}: subject={factor['subject']!r} origin={factor['origin']!r} "
                      f"source={factor['source']!r} effect={factor['effect']!r}")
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
                "argus": {"decision": entry["decision"], "resource": entry["resource"], "run_id": entry["run_id"],
                          "explanation": entry.get("explanation", ""), "factors": entry.get("factors", [])},
            }))


if __name__ == "__main__":
    main()
