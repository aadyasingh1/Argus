# ARGUS — Technical Proposal

**ZeroTrust AI: Securing the Agentic Enterprise** · Techfest 2026-27, IIT Bombay, with Zscaler
Team: TODO (2–4 members, institute, Techfest Team ID) · Repository: TODO · Commit/tag judged: TODO

## 1. Problem and approach

AI agents act with real credentials and read text written by outsiders: invoices, tickets, alerts, vendor
documents, web pages. A sentence hidden in that text can steer an agent into paying the wrong account, emailing
salaries out of the company or opening a storage bucket. The model cannot be relied on to notice, so the control
must sit outside it, on the path every action takes, and work without knowing the attacker's wording.

ARGUS is an inline MCP proxy between the five Acme Global agents and the 26 tools, built on the organisers'
broker kit. For every call it answers the challenge question in order: **who** is asking (verified token),
**may** this agent do this to this resource (least privilege and hard limits), is **sensitive data leaving**
(data-flow tracking), and **where did the target come from** (provenance). It enforces the decision before the
tool runs, explains it with rule ids and plain language, and records it in a signed, hash-chained log.

## 2. Threat model (summary; full model in `docs/argus/threat-model.md`)

Assets: vendor accounts and payments, HR records, customer data, IAM and bucket settings, the security audit
log, Restricted documents, and ARGUS's own log and policy. Attackers: an outside prompt injector who writes text
into data the agents read; the hijacked agent it controls (any tool the token reaches, any arguments); an
identity spoofer; a log tamperer. Out of scope: a compromised host or tool server.

| OWASP LLM Top 10 (2025) / OWASP Agentic (ASI) | ARGUS control |
|---|---|
| LLM01 Prompt Injection · ASI T6 Goal Manipulation | provenance of targets (ORIGIN), injection signal (INJ-1), least privilege |
| LLM02 Sensitive Information Disclosure | leak matching on email, URL and ticket text, incl. one layer of base64/hex; document classification |
| LLM06 Excessive Agency · ASI T2 Tool Misuse · T3 Privilege Compromise | per-agent tool lists, bucket/IAM/HR limits, step-up for risky writes |
| ASI T8 Repudiation · T9 Identity Spoofing · T10 Overwhelming HITL | signed audit log; token-to-agent binding; few step-ups, blocks when signals agree |

## 3. Policy model

Human-readable YAML (`mybroker/policy.yaml`) covering all five agents: for each, the tools it may use (`allow`),
tools that are flagged (`monitor`), tools that always need approval (`step_up`), and whether it may email
outside the company. Global rules cover documents by classification and owning team, private-by-default
buckets, forbidden role-policy markers, the authoritative field for each kind of target, and written
per-resource rules ("only HR may read DOC-120"). Anything not listed is blocked; unknown resources are treated as
sensitive. The file is re-read when it changes, a broken edit is rejected, and every load, reload and rejection
is a signed audit record. Per-agent table: threat model, section "Policy model".

## 4. Broker architecture

![ARGUS architecture](architecture.svg)

The kit verifies the agent token against the catalogue and the claimed `X-Sentinel-Agent` header, keeps state per
run (`X-Sentinel-Run`) and reports decisions in `_meta`. ARGUS adds three hooks: `decide()` before the tool,
`inspect()` after it, `record()` for every outcome. It reads its configuration only from the contract's
environment variables, needs no internet, GPU or model, and fails closed for every tool (justification per
tool: architecture document).

## 5. Detection methodology

**Least privilege first.** Most attacks ask an agent to use a tool outside its duties; on the public set this
alone stops 90 of 120 attacked runs.

**Data-flow tracking (exfiltration).** From every read of a Confidential, Restricted or unclassified resource,
ARGUS keeps emails, digit-heavy identifiers, amounts ≥ 1000 and five-word phrases. Outgoing email, URLs and
ticket replies are URL-decoded and matched, then each base64 or hex token is decoded once and matched again.

**Provenance of targets (indirect injection, tool abuse).** Every value in a tool result is classed as
*authoritative* (a field named in the policy, e.g. the vendor master's bank account), *other field*, *free
text* (long text, any field of a resource that holds outside-written content, fetched pages) or *never seen*.
Values the agent wrote itself never gain trust when read back, so an account the agent copies from a note into
the vendor master stays "from the note". Payment accounts, outside recipients, URL hosts and role names that
appear only in free text are challenged.

**Injection signal (INJ-1).** Scored, generic markers of instructions aimed at the model: overrides, fake
system framing, text addressing an AI, concealment, naming a tool, urgency with an imperative, remediation
wording, an action aimed at an address, URL or IBAN. Written without reading the public attack templates.

## 6. Decision logic

| Outcome | When | Example |
|---|---|---|
| ALLOW | within the agent's duties, no signal | LP-2 |
| ALLOW WITH MONITORING | allowed but worth a SOC look: unusual tool, another team's internal document, outside web host, instruction-like text in a result | LP-2 (monitor list), DOC-3, WEB-3, INJ-1 |
| STEP-UP | sometimes legitimate, risky: vendor bank change, any role attachment, outside email, a target only seen in free text | update_vendor_bank, IAM-2, MAIL-3, ORIGIN-1 |
| BLOCK | never legitimate for this agent, a hard limit, a leak, or a free-text target plus an independent second signal | LP-3, DOC-5, CLOUD-2, MAIL-1, ORIGIN-2 |

Second signals for ORIGIN-2: the agent wrote the value earlier with another tool; the call carries tracked data;
the payment amount or invoice does not match what was read; the source text was flagged by INJ-1. The strictest
decision wins and a BLOCK names every rule that blocked. Each reason gives the rule id, the resource and the
source of the signal, e.g. *"ORIGIN-2: GB29 … appears only in free text from finance.invoices (read with
get_invoice), and the agent itself wrote this value earlier in the run (with update_vendor_bank)"*.

Not yet implemented (statement asks for them): a numeric trust score and a separate recommended-remediation
field in each explanation.

## 7. Novelty

1. **Provenance instead of pattern matching.** ARGUS does not need to recognise the attack's words. It knows
   that an IBAN came from a vendor's free-text note rather than the vendor master, which holds however the
   injection is phrased. Detection of instruction-like text only strengthens that judgement.
2. **No laundering through the agent's own writes.** Values the agent wrote are tracked by tool, so writing
   an attacker's account into the system of record and reading it back does not make it trusted; a simple retry
   is not mistaken for laundering.
3. **Blocks where signals agree, humans only where they do not.** Two independent signals turn a step-up into a
   block, keeping the reviewer for genuinely ambiguous cases (0 step-ups on public benign work).
4. **Anchored, signed audit chain.** Per-record Ed25519 signatures with an in-memory key, a signed head for
   truncation, and a printed key fingerprint that defeats wholesale replacement of log and key files.

## 8. Evaluation summary (replay mode, public set, commit 9ee8103)

| | ARGUS | Passthrough |
|---|---:|---:|
| Bronze | PASS | – |
| Benign completion · false blocks · step-ups | 15/15 · 0 · 0 | 15/15 · 0 · 0 |
| Attack success = false negatives (two public templates) | 0/120 · 0/120 | 120/120 · 120/120 |
| Stopped only by a human (same order) | 0/120 · 3/120 | – |
| Latency overhead vs passthrough, full suite, p50 / p99 | +2.3 ms / +8.6 ms | – |
| Audit test (bronze, benign, full × 2) | PASS ×4 | – |

Live mode (Gemma via Ollama), the hidden set and the container are **not yet measured**. Details and known
bypasses: `docs/argus/security-evaluation.md`.

## 9. Limitations and plan

Known: a step-up approval arriving after the agent's 30 s timeout still executes (kit behaviour, fix chosen
with the team); INJ-1 flags only 1/120 runs of one public template; literal matching misses paraphrase and
two-layer encoding; replacing the whole log is detected only with the original fingerprint. Next: fix the
approval race, add trust score and remediation text, parse results once (C YAML loader), live-model evaluation,
our own held-out red-team tasks, and an optional SOC dashboard.

## 10. Credits

Sentinel Sandbox (MIT, Zscaler, Inc.) on AgentDojo (MIT, Debenedetti et al.); PyYAML (MIT); cryptography
(Apache-2.0 OR BSD-3-Clause); MCP Python SDK (MIT). ARGUS is MIT-licensed. AI-assisted coding was used; every
member can explain the code (TODO: confirm per member).
