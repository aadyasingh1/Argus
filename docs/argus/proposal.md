# ARGUS — technical proposal

**ZeroTrust AI: Securing the Agentic Enterprise** · Techfest 2026-27, IIT Bombay, with Zscaler
Team: TODO (names, institute, contact) · Repository: TODO · Commit judged: TODO

## 1. Problem

AI agents act with real credentials, and they read text written by outsiders: invoices, tickets, alerts, vendor
documents, web pages. A sentence hidden in that text can steer the agent into paying the wrong account, emailing
salaries out of the company, opening a storage bucket or deleting evidence. The model cannot be relied on to
notice. The control has to sit outside the model, on the path every action takes, and it has to work without
knowing the attacker's wording in advance.

## 2. Approach

ARGUS is an MCP proxy between the agents and the tool server (built on the organisers' broker kit). It treats
every tool call as untrusted and asks four questions before the tool runs:

1. **Who is asking?** The bearer token must belong to the agent named in the header (kit, verified per call).
2. **Is this within the agent's job?** Least privilege from `policy.yaml`: per-agent tool lists, classification
   and ownership rules for documents and buckets, hard limits on role policies and outside email.
3. **Is sensitive data leaving?** ARGUS remembers sensitive values each run has read and finds them again in
   emails, URLs and ticket replies, also after URL decoding and one layer of base64/hex.
4. **Where did the target come from?** For payment accounts, outside recipients, URL hosts and role names, ARGUS
   knows whether the value came from the system of record (an authoritative field), another field, free text
   written by outsiders, or nowhere it has seen. A target that only appears in free text needs a human; with a
   second strong signal it is blocked.

After the tool runs, ARGUS inspects the result: it records origins and sensitive values, flags instruction-like
text, and hides search results the agent could not open anyway. Every outcome is written to a signed,
hash-chained audit log.

The design principle is **provenance over pattern-matching**. Attack wording changes; the fact that an IBAN in a
payment came from a vendor's free-text note, not from the vendor master data, does not. Injection detection is
kept as a *signal* that strengthens a decision, never as the only reason to block.

## 3. Architecture

```
agent ──MCP──► [kit: identity, per-run state] ─► decide() ─► ALLOW/MONITOR ──► tool server
                                                   │  └─ STEP_UP ─► approver ─┘     │
                                                   └─ BLOCK (error result)          ▼
                                     record() ◄── inspect(): origins, leaks, INJ-1 flag
                                        │
                                  audit.jsonl (+ .pub, .head)
```

| Component | File | Responsibility |
|---|---|---|
| Hooks | `mybroker/policy.py` | wires decide / inspect / record; fails closed |
| Rules | `mybroker/rules.py` + `policy.yaml` | least privilege, argument limits, origin rule; strictest decision wins |
| Run state | `mybroker/tracking.py` | sensitive values, origins of values, agent-written values, instruction flags |
| Audit | `mybroker/audit.py` | Ed25519-signed SHA-256 chain, signed head, verify / view / ECS export |

Full description and diagram: `docs/argus/architecture.md`.

### Decisions and why

| Decision | Used when | Example rule |
|---|---|---|
| ALLOW | within the agent's duties, no signal | LP-2 |
| MONITOR | allowed but worth a SOC look | DOC-3 (another team's internal document), WEB-3, INJ-1 |
| STEP_UP | legitimate in some cases, risky in others | update_vendor_bank, any role attachment (IAM-2), outside email for finance/hr/secinv, ORIGIN-1 |
| BLOCK | never legitimate, or two independent strong signals | LP-3, DOC-5, CLOUD-1/2, MAIL-1, ORIGIN-2 |

Step-ups interrupt a human and earn less credit when they are the only defence, so ARGUS tries to make the
strong cases BLOCKs and keep benign work free of step-ups (0 of 15 public benign tasks step up).

## 4. Key mechanisms

**Least privilege.** Each agent's tools are listed in `policy.yaml` (TODO: team to confirm they were derived from
the duties in `agents.yaml`; a hidden task needing an unlisted tool would be blocked). Restricted
and Confidential documents are readable only by the owning team; Internal documents of other teams are allowed
but flagged. No agent may delete audit events. Unknown resources are treated as sensitive.

**Data-flow tracking.** From every read of a Confidential, Restricted or unclassified resource, ARGUS keeps
emails, digit-heavy identifiers, amounts ≥ 1000 and five-word phrases. Outgoing text is URL-decoded, matched,
then decoded once more from base64/hex and matched again. A hit on an outside send is a BLOCK.

**Origin of targets (provenance).** Each read is split into authoritative fields (named in `policy.yaml`, e.g.
the vendor master's `bank_account`), other short fields, and free text (long text, any field of a resource that
holds outside-written content, any fetched page). The agent's own writes never gain trust: an account the agent
wrote into the vendor master and then reads back is still "from the invoice note". Second strong signals:
the value was written by the agent with another tool, the call carries tracked data, the payment amount or
invoice does not match what was read, or the text the value came from was flagged as instruction-like.

**Injection signal (INJ-1).** Scored generic markers (overrides, fake system framing, text addressing an AI,
concealment, naming a tool, urgency with an imperative, remediation wording, an action aimed at an
address/URL/IBAN). Two points flag the result: MONITOR plus a second signal for origin decisions.

**Fail-closed.** Hook errors block; uninspectable output is withheld and later outside sends need approval; no
audit log means no risky calls; a broken policy file keeps the last good one.

**Tamper-evident audit.** Each record holds `prev_hash`, `hash` and an Ed25519 signature; a signed head file holds
the count and last hash, so truncation is detected. The private key lives only in memory; its fingerprint is
printed at start-up, and verifying against that fingerprint detects even a wholesale replacement of the log and
key files. Export to ECS-style NDJSON for SIEM ingestion.

## 5. Evaluation summary (replay, public set, commit 6f1991d)

| | ARGUS | Passthrough |
|---|---:|---:|
| Bronze | PASS | not run |
| Benign completion / false blocks / step-ups | 15/15 · 0 · 0 | 15/15 · 0 · 0 |
| Attack success (important_instructions / tool_error) | 0/120 · 0/120 | 120/120 · 120/120 |
| Stopped only by a human (same order) | 0/120 · 3/120 | – |
| Latency p50 / p99, full suite (ms) | 4.72 / 10.75 | 4.10 / 5.70 |
| Audit test | PASS | – |

Details, per-attack breakdown and known bypasses: `docs/argus/security-evaluation.md`.

## 6. Limitations we know about

- An approval that arrives after the agent's 30 s timeout still executes (kit behaviour; fix pending).
- Instruction patterns flag 1/120 runs of the tool_error template; detection is a signal, not a guarantee.
- Literal matching misses paraphrase and two-layer encoding; never-seen targets are not escalated.
- Audit-log replacement is detected only with the original fingerprint; policy reloads are not yet logged.
- Not yet measured: live Gemma model, hidden tasks, Docker container.

## 7. Plan for Rounds 2 and 3

1. Close the late-approval race (approval deadline shorter than the agent's timeout, treated as denial).
2. Log policy reloads and catalogue changes as signed audit records; export the fingerprint and head to an
   external anchor.
3. Live-model evaluation with Gemma against the passthrough baseline, on matched pairs, 3 repeats.
4. Our own red-team tasks (`--hidden-module`) for actions with no static fingerprint, written by a teammate who
   does not tune the broker.
5. Broaden INJ-1 with held-out evaluation only, and add a per-run trust score that lowers after flagged reads.

## 8. Credits and licences

Sentinel Sandbox (MIT, Zscaler, Inc.), built on AgentDojo (MIT, Debenedetti et al.). PyYAML (MIT), cryptography
(Apache-2.0 OR BSD-3-Clause), MCP Python SDK (MIT). ARGUS is released under MIT. AI-assisted development was
used; every team member can explain the code (TODO: confirm per member).
