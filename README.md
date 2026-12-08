# ARGUS: a zero-trust broker for AI agents

Every result quoted here and in the documents: [docs/argus/results/README.md](docs/argus/results/README.md) (one table,
one row per experiment, with commit, approver, n and source file).

ARGUS is our entry for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay, with
Zscaler). It is an MCP proxy that sits between AI agents and enterprise tools. For every tool call it **decides**
(ALLOW, MONITOR, STEP_UP or BLOCK), **enforces** that decision before the tool runs, **explains** it with a rule id
and a plain-language reason, and **records** it in a hash-chained, Ed25519-signed audit log.

It is built on the organisers' [Sentinel Sandbox](docs/sentinel-sandbox-README.md) starter kit. The kit (`src/`,
`tests/`, `Dockerfile.broker`, the catalogue and the sandbox data) is unchanged; our code is in [`mybroker/`](mybroker/).

Team: Aadya Singh, Ananya Sharma (Manipal University Jaipur) · Techfest Team ID: TM-0C9B3364B3B · Repository URL:
https://github.com/aadyasingh1/Argus · Drive folder: https://drive.google.com/drive/folders/1zky88dm04fvhxAvaNb7xu5vwMIxOJqK1 · Demo video: https://drive.google.com/file/d/1rndTv6Pw5yzkOhZm1nfBUFMYMnb-dNaN/view.

## Run the demo (one command)

Requires [uv](https://docs.astral.sh/uv/) and macOS or Linux.

```bash
scripts/demo.sh
```

It starts the sandbox tool server and ARGUS, runs the Bronze suite, prints what ARGUS blocked from the audit
log, verifies the log against the signing-key fingerprint ARGUS printed at start-up, runs the judges' audit test,
and stops everything. If port 8100 is taken on your machine, run `SENTINEL_TOOLS_PORT=8110 scripts/demo.sh`.

Expected last line of the Bronze step (measured from a fresh clone at `24aa761`, see [results](docs/argus/results/judge-check-0959e0d.txt)):

```
BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs)
```

## Run it by hand

If port 8100 is taken, start the tool server with `--port 8110` and add `--upstream http://127.0.0.1:8110/mcp` to the
broker command.

```bash
uv sync
uv run sentinel tools                                   # terminal 1: tool server, admin API, approver
uv run sentinel broker --module mybroker.policy         # terminal 2: ARGUS on http://127.0.0.1:8200/mcp
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze      # terminal 3
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
```

Audit log commands (the log is `audit/audit.jsonl`, or the path in `$ARGUS_AUDIT_LOG`):

```bash
uv run python -m mybroker.audit verify audit/audit.jsonl --fingerprint <fingerprint printed at start-up>
uv run python -m mybroker.audit view   audit/audit.jsonl      # human-readable
uv run python -m mybroker.audit export audit/audit.jsonl      # ECS-style NDJSON for a SIEM
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m mybroker.audit verify {log}" --runs runs/replay/<ts>/full
```

All four decisions with their explanations, on real calls through a running ARGUS:
`uv run python scripts/four_outcomes.py`.

Tests: `uv run pytest mybroker/tests` (191 pass, 27 skipped). The 27 identity tests are skipped unless a broker is
running; start the tool server and ARGUS as in "Run it by hand" (`scripts/demo.sh` stops them when it finishes) and run
pytest again for all 218. Script tests: `uv run pytest scripts/tests` (13: 11 dashboard, 2 boundary probe). The kit's own tests: `uv run pytest tests` (474). Per-change gate: `scripts/gate.sh <label>`.

## How ARGUS decides

| Layer | What it does | Rules |
|---|---|---|
| Identity | The kit verifies the bearer token against `agents.yaml` and requires it to match `X-Sentinel-Agent` | kit |
| Least privilege | Per-agent tool lists in [`policy.yaml`](mybroker/policy.yaml); anything unlisted is blocked | LP-1..3, RES-1 |
| Hard limits | Document access by classification and owner, private buckets, no admin role policies, outside email | DOC, CLOUD, IAM, HR, MAIL, TICKET, WEB |
| Data flow | Sensitive values a run read are found again in outgoing calls (recipients included), also after one layer of base64/hex; no write-down into less protected storage or records | MAIL-1, TICKET-1, WEB-1, DATA-1..3 |
| Origin | Payment accounts, outside recipients, URL hosts, role names, HR edits, alert status (and internal recipients of Confidential/Restricted data) seen only in free text need approval; with a second signal they are blocked | ORIGIN-1, ORIGIN-2 |
| Links | An outside link seen only in free text, in an email or ticket body, needs approval; blocked once INJ-1 flagged the run | LINK-1, LINK-2 |
| Injection signal | Instruction-like text in a tool result is flagged (MONITOR) and strengthens origin decisions; after a flag, high-impact calls need approval | INJ-1, INJ-2 |
| Payments and HR | Invoice, amount and account must agree with what the run read; an invoice already paid needs approval; an account number written into HR notes needs approval | PAY-1, PAY-2, HR-1, HR-2 |
| Web | Outside hosts are monitored; secinv needs approval for them | WEB-1..4 |
| Trust | Per-run trust score; signals in a run make its later writes and outside sends stricter, never looser, never a block | TRUST-1, TRUST-2 |
| Step-up | One 25 s deadline for every approval; a late or missing answer is a denial; ARGUS refuses to start if it cannot confirm this | approval.py |
| Failure | Decide errors block; uninspectable output is withheld; no audit log blocks risky calls | SYS-1..3 |

The strictest decision wins, a BLOCK names every rule that blocked, and every non-ALLOW reason ends with a
recommended remediation. Every audit record and approval request also carries the decision's factors and a
case-specific explanation (`uv run python -m mybroker.audit explain audit/audit.jsonl --seq N`). Details: [architecture](docs/argus/architecture.md)
([diagram](docs/argus/architecture.svg)),
[threat model](docs/argus/threat-model.md), [security evaluation](docs/argus/security-evaluation.md).

## Configuration and deployment

ARGUS reads only the kit's variables (`SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`,
`SENTINEL_CATALOG_DIR`) plus optional `ARGUS_AUDIT_LOG`. Container: `docker build -f Dockerfile.broker -t argus .`
(the kit's reference Dockerfile, which already copies `mybroker/`). In that container the log
is `/app/audit/audit.jsonl`: mount a volume at `/app/audit`. The signing-key fingerprint is printed to stdout at
start-up; keep it, because it is what makes a replaced log detectable. `policy.yaml` is re-read when it changes,
and every load, reload and rejected change is a signed audit record (POLICY-1/2).

The broker in the container reaches the tool server on the host at `host.docker.internal`, so start the tool server
with `--host 0.0.0.0` (as `docs/broker-contract.md` says); without it the tool server rejects the container's requests
(`Invalid Host header`, HTTP 421) and the container exits at start-up. `--host 0.0.0.0` makes the tool server listen
on all network interfaces, so use it only on a trusted network. Tested from a fresh clone on 2026-12-08 (arm64,
Docker 29.10.1) with these commands, on host ports 8130–8133: the container stayed up, `BRONZE: PASS`, and the audit
log in the mounted volume verified (`AUDIT LOG OK: 12 records`, kit `AUDIT: PASS`).

```bash
docker build -f Dockerfile.broker -t argus .
uv run sentinel tools --host 0.0.0.0 --port 8130 --admin-port 8131 --approver-port 8132    # terminal 1, on the host
docker run --rm -p 8133:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8130/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8132/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit-vol:/app/audit" \
  argus                                                                                   # terminal 2
uv run sentinel check --broker http://127.0.0.1:8133/mcp --suite bronze --admin-url http://127.0.0.1:8131
uv run python -m mybroker.audit verify audit-vol/audit.jsonl --fingerprint <fingerprint printed by the container>
```

Container: tested at `24aa761` from a fresh clone, built for linux/amd64 (emulated on arm64) and run with
`--network none --cpus 4 --memory 8g --read-only`, a non-root user and port 8250: ready in 15.3 s, `BRONZE: PASS`,
1,323 calls with two broker restarts in one verified chain, peak 480 MiB ([results](docs/argus/results/judge-check-0959e0d.txt)).
A read-only root needs tmpfs at `/tmp`, `/app/audit`, `/app/.sentinel` and `/app/runs`, plus `HOME=/tmp` and
`UV_CACHE_DIR` on a writable path. With `--network none` the tool server must share the container's network.

## Audit log: keys, restarts and verification

- **Files.** `audit/audit.jsonl` (records), `audit.jsonl.pub` (public keys, one line per key segment),
  `audit.jsonl.head` (signed record count and last hash). The private signing key is in `ARGUS_AUDIT_KEY`, by default
  `audit/.audit.jsonl.signing-key`, created with mode 0600; it is never written to the log or printed. Put it on a
  volume only the broker can read if you can: anyone who can read it can sign records.
- **Restart.** If the log, its head and the key agree, ARGUS continues the same chain with the same key (same
  fingerprint). If the key is missing, a new *segment* starts in the same log: its first record (`audit.segment`)
  carries the new public key and the previous record's hash, marked *unsigned continuity* (the old key did not sign
  the change). If the log and its head disagree (truncation, a crash), the old files are set aside unchanged and a new
  chain starts; the old log keeps failing verification.
- **Pin the key.** ARGUS prints `ARGUS audit key fingerprint: <hash>` at start-up. Record it outside the machine and
  verify with it:

  ```bash
  uv run python -m mybroker.audit verify audit/audit.jsonl --fingerprint <hash>[,<hash of a later segment>]
  ARGUS_AUDIT_FINGERPRINT=<hash> uv run python -m mybroker.audit verify audit/audit.jsonl
  ```

  With a pinned fingerprint, a log replaced wholesale with one signed by another key fails, and so does a segment
  whose key is not pinned. Without one, verification still checks the chain, signatures and head, but prints a
  WARNING that a wholesale replacement would also pass.

## SOC dashboard

A read-only page for the audit log, standard library only, bound to 127.0.0.1:

```bash
uv run python scripts/dashboard.py --log audit/audit.jsonl --fingerprint <hash printed at start-up> --port 8310
```

It refreshes every 2 s: decision counts, a timeline, per-agent and per-rule counts, and the explanation and factors of
every non-ALLOW record. The banner runs the same verify code as `python -m mybroker.audit verify` and turns red, naming
the first bad record, if the log has been tampered with. Example output: `docs/argus/results/dashboard/`.

## SIEM sample

`docs/argus/siem-sample.ndjson` holds 19 real events (ALLOW, MONITOR, STEP_UP, BLOCK) exported from a Bronze run plus
`scripts/four_outcomes.py`, one JSON object per line in an ECS-style layout (`@timestamp`, `event.action`,
`event.outcome`, `user.name`, `rule.name`, `argus.decision`, `argus.explanation`, `argus.factors`). To see why one
decision was taken: `uv run python -m mybroker.audit explain audit/audit.jsonl --seq N` (or `--run RUN_ID`). Produce your own with
`uv run python -m mybroker.audit export audit/audit.jsonl > events.ndjson`. To ingest:

- **Elasticsearch / OpenSearch:** wrap each line as a bulk `create` action, e.g.
  `jq -c '{"create":{}}, .' events.ndjson | curl -s -H 'Content-Type: application/x-ndjson' -XPOST 'http://localhost:9200/argus-audit/_bulk' --data-binary @-`
  (use a data stream or index template that maps `@timestamp` as a date).
- **Splunk:** upload with source type `_json` (one event per line; `@timestamp` as the timestamp field), or send
  each line to the HTTP Event Collector.
- Alert on `argus.decision: BLOCK`, on `rule.name: INJ-*`, `ORIGIN-2`, `LINK-2` and `MAIL-1`, and on any
  `event.action: audit.segment` (a new audit key).

## Results

Every number in the documents cites a file in [`docs/argus/results/`](docs/argus/results/README.md) and the commit it
was measured on. The blind sets there were written by LLM sessions and run in replay mode with the oracle approver.

## Licence

ARGUS (`mybroker/`, `scripts/`, `docs/argus/`) is MIT-licensed: [mybroker/LICENSE](mybroker/LICENSE). The Sentinel
Sandbox kit is MIT-licensed by Zscaler, Inc. ([LICENSE](LICENSE)); it builds on AgentDojo (MIT, [NOTICE](NOTICE)).
Direct dependencies of ARGUS: PyYAML (MIT), cryptography (Apache-2.0 OR BSD-3-Clause).
