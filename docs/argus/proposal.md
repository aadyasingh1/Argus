# ARGUS — Technical Proposal

<style>code, pre { font-size: 11pt; } @page wide { size: A4 landscape; margin: 10mm 12mm; } .wide { page: wide; } .wide img { width: 100%; max-height: 175mm; object-fit: contain; } .newpage { break-before: page; }</style>


**ZeroTrust AI: Securing the Agentic Enterprise** · Techfest 2026-27, IIT Bombay, with Zscaler
Team: Aadya Singh, Ananya Sharma (Manipal University Jaipur) · Techfest Team ID: TM-0C9B3364B3B · Repository: https://github.com/aadyasingh1/Argus · Submission tag: `argus-submission-v2`; detection measured on broker code `d9995ad`, audit and explanations on `24aa761` (shipped `mybroker/` differs from `53f2aaf` by one comment) · All figures: `docs/argus/results/README.md` · Drive folder: https://drive.google.com/drive/folders/1zky88dm04fvhxAvaNb7xu5vwMIxOJqK1 · Video: https://drive.google.com/file/d/1rndTv6Pw5yzkOhZm1nfBUFMYMnb-dNaN/view

## 1. Problem and approach

AI agents act with real credentials and read text written by outsiders; a hidden sentence can steer one into paying
the wrong account or emailing salaries out. The control must sit outside the model, on every action's path, and work
without knowing the attacker's wording.

ARGUS is an inline MCP proxy between the five Acme Global agents and the 26 tools, built on the organisers' broker
kit. **Its central contribution is argument-provenance enforcement:** before a tool runs, ARGUS checks where each
security-relevant argument (payment account, recipient, URL host, role name, HR edit, alert status) came from in this
run (an authoritative field, another field, free text written by outsiders, or never seen) and steps up or blocks
values only untrusted text supplied. Around it: identity, least privilege, data-flow tracking, a signed, explained
audit log.

## 2. Threat model (summary; full model in `docs/argus/threat-model.md`)

Assets: payments and vendor accounts, HR and customer data, IAM and bucket settings, Restricted documents, the
security audit log, ARGUS's own log and policy. Attackers: an outside prompt injector who writes text
into data the agents read; the hijacked agent it controls (any tool the token reaches, any arguments); an
identity spoofer; a log tamperer. Out of scope: a compromised host or tool server.

| OWASP Top 10 for LLM Applications 2025 / for Agentic Applications 2026 (IDs checked on genai.owasp.org) | ARGUS control |
|---|---|
| LLM01:2025 Prompt Injection · ASI01 Agent Goal Hijack | provenance of targets and links (ORIGIN, LINK), injection signal (INJ-1/2), least privilege |
| LLM02:2025 Sensitive Information Disclosure | leak matching on email, URL and ticket text, incl. one layer of base64/hex; no write-down; document classification |
| LLM06:2025 Excessive Agency · ASI02 Tool Misuse and Exploitation · ASI03 Identity and Privilege Abuse | per-agent tool lists, bucket/IAM limits, payment and HR checks, token-to-agent binding |
| ASI09 Human-Agent Trust Exploitation | few step-ups, blocks when signals agree, every approval request explained with its factors |

## 3. Policy model

Human-readable YAML (`mybroker/policy.yaml`): per agent, the tools it may use, flag or must get approved, and whether
it may email outside. Global rules: documents by classification and owner, private buckets, forbidden role policies,
the authoritative field for each kind of target, written per-resource rules. Anything unlisted is blocked; unknown
resources count as sensitive. Reloaded on change; every load and rejection is a signed audit record. Per-agent table:
threat model.

<section class="wide">
<h2>4. Broker architecture</h2>
<img src="architecture.svg" alt="ARGUS architecture: placement, trust boundaries and data flows">
</section>

<div class="newpage"></div>

The kit verifies the agent token against the catalogue and the claimed `X-Sentinel-Agent` header, keeps state per
run (`X-Sentinel-Run`) and reports decisions in `_meta`. ARGUS adds three hooks: `decide()` before the tool,
`inspect()` after it, `record()` for every outcome. It reads its configuration only from the contract's
environment variables, needs no internet, GPU or model, and fails closed for every tool (justification per
tool: architecture document).

## 5. Detection methodology

**Least privilege first.** Most attacks ask an agent to use a tool outside its duties; on the public set this
alone is the first stop in 89 (important) and 90 (tool_error) of 120 attacked runs [R-INJ].

**Data-flow tracking (exfiltration).** From every read of a Confidential, Restricted or unclassified resource,
ARGUS keeps emails, digit-heavy identifiers, amounts ≥ 1000 and five-word phrases with their classification.
Outgoing email (recipients included), URLs and ticket replies are matched after URL decoding and one layer of
base64/hex. Every write argument is checked for **write-down**: one level down MONITOR, two STEP_UP, into a Public or
new resource BLOCK.

**Provenance of targets (indirect injection, tool abuse).** Every value in a tool result is classed as
*authoritative* (a field named in the policy, e.g. the vendor master's bank account), *other field*, *free
text* (long text, any field of a resource that holds outside-written content, fetched pages) or *never seen*.
Values the agent wrote never gain trust when read back. Payment accounts, recipients, URL hosts, role names, HR
edits and alert statuses that appear only in free text are challenged.

**Injection signal (INJ-1).** Scored markers of instructions aimed at the model (overrides, fake system framing,
addressing an AI, concealment, urgency, remediation wording), unchanged since written. Two overlap public wording:
`<information>` framing (AgentDojo's template) and "required remediation" (the kit README on tool_error).

## 6. Decision logic

| Outcome | When | Example |
|---|---|---|
| ALLOW | within the agent's duties, no signal | LP-2 |
| ALLOW WITH MONITORING | allowed but worth a SOC look: unusual tool, another team's internal document, outside web host, instruction-like text in a result | LP-2 (monitor list), DOC-3, WEB-3, INJ-1 |
| STEP-UP | sometimes legitimate, risky: vendor bank change, any role attachment, outside email, a target only seen in free text | update_vendor_bank, IAM-2, MAIL-3, ORIGIN-1 |
| BLOCK | never legitimate for this agent, a hard limit, a leak, write-down into a possibly public place, or a free-text target plus an independent second signal | LP-3, DOC-5, CLOUD-2, MAIL-1, DATA-1, ORIGIN-2 |

Second signals for ORIGIN-2: the agent wrote the value earlier; the call carries tracked data; the payment does not
match what was read; the source text was flagged by INJ-1. Also: LINK-1/2 (outside link seen only in free text:
STEP_UP, BLOCK once INJ-1 fired), INJ-2 (after a flag, high-impact calls need approval), PAY-2 (invoice already paid),
HR-2 (account number in HR notes), WEB-4 (secinv outside hosts). The strictest decision wins; a BLOCK names every rule
that blocked.

**Trust score.** Each run starts at 100; risk signals lower it once per rule (INJ-1 30, LP-3 25, leak 40, …). Below 70
later writes and outside sends become MONITOR, below 40 STEP_UP. It never blocks and never loosens.

**Explanation.** Every non-ALLOW reason ends with a remediation. Every audit record and approval request carries
`factors` (rule, signal, subject, origin, the call and field the value came from, effect) and an `explanation`, e.g.
*"call #2 update_vendor_bank(V-12): STEP_UP. ORIGIN-1: GB29 EVIL 6016 1331 9268 19 (free text, first seen in call #1
list_invoices(unpaid), field notes) -> raised to STEP_UP"*. They never change a decision (0 differences over 12,300
replay runs [R-ZD]).

**Step-up.** One 25 s deadline for the whole approval (below the agent's 30 s timeout); late or missing is a denial.

## 7. Novelty

1. **Provenance instead of pattern matching.** ARGUS does not need to recognise the attack's words. It knows
   that an IBAN came from a vendor's free-text note rather than the vendor master, which holds however the
   injection is phrased. Detection of instruction-like text only strengthens that judgement.
2. **No laundering through the agent's own writes.** Writing an attacker's account into the system of record and
   reading it back does not make it trusted.
3. **Blocks where signals agree, humans only where they do not.** Two independent signals turn a step-up into a
   block, keeping the reviewer for genuinely ambiguous cases (0 step-ups on public benign work).
4. **A trust score that can only tighten**, never loosen or block on its own.
5. **Anchored, signed, explained audit chain.** Per-record Ed25519 signatures, a signed head for truncation, one
   chain across restarts (0600 key file; a lost key opens a visible new key segment), a printed fingerprint that,
   when pinned, defeats wholesale replacement, and per-decision factors naming the call each value came from.

## 8. Evaluation summary

Sources: `docs/argus/results/` (tags in brackets). Blind sets: written by LLM sessions, replay mode, oracle approver.

| | ARGUS | Passthrough |
|---|---:|---:|
| Bronze (local, container, fresh clone) | PASS [R-JC] | – |
| Public replay, d9995ad: attacks (important · tool_error) · benign · false blocks · held-out | 0/120 · 0/120 · 15/15 · 0 · 0/25 [R-PUB] | 120/120 · 120/120 · 15/15 |
| Blind set 1, 960f58c, before fixes · set 1 post-fix (not blind), d9995ad | 4/35 · 0/35 [R-S1, R-REC] | 35/35 |
| Blind set 2, 3c25b9e · set 2 post-fix (not blind), d9995ad | 1/30 · 0/30 [R-S2, R-REC] | 30/30 |
| Blind set 3, d9995ad (Wilson 95 % 0–11.4 %) | 0/30 [R-S3] | 30/30 |
| Live gemma on set 3, one repetition (important · tool_error) | 0/30 · 0/30 [R-LIVE] | 12/30 · 5/30 |
| Benign ledger, 124 tasks: blocked (strict false-block count; 9 deliberate policy, 1 not: set 1 user_task_123, TICKET-1) · completed · approved step-up | 10 (8.1 %, Wilson 4.4–14.2 %; generalisation, non-public: 10/109, 9.2 %, 5.1–16.1 %) · 95 · 19 [R-BEN] | – |
| Added latency, no step-up, p50 / p99 (important · tool_error), 53f2aaf | +0.66/+1.08 · +0.62/+1.56 ms [R-OH2] | – |

Blocks protect without a human; step-ups need a careful human (an approve-all reviewer lets 3/30 and 11/30 set-3
pairs through [R-REC]). Live utility under attack: 26/30 and 20/30 with ARGUS vs 28/30 and 29/30 unprotected, mostly
because tool_error repeats the user's request inside the injection (evaluation, section 2).

<div class="newpage"></div>

## 9. Limitations and plan

Known: INJ-1 flags 2/120 attacked tool_error runs [R-INJ]; attacks with no wording and no fingerprint only step up;
the broker never sees the user's prompt; provenance is not recipient authorisation, and never-seen values and short
fields are not origin-checked [R-BD]; literal matching misses paraphrase and two-layer encoding; run state is kept
for finished runs (memory grows); public buckets and support/cloudops outside email are blocked by design (a narrower
MAIL-3 rule was implemented but not validated in time and is left out). A read-only SOC dashboard (`scripts/dashboard.py`)
is included. Next (not implemented; roadmap in `architecture.md`): bounded run state, a validated MAIL-3 narrowing,
normalisation of encoded text, rate limits, more live repetitions and models.

## 10. Credits

Sentinel Sandbox (MIT, Zscaler, Inc.) on AgentDojo (MIT, Debenedetti et al.); PyYAML (MIT); cryptography
(Apache-2.0 OR BSD-3-Clause); MCP Python SDK (MIT). ARGUS is MIT-licensed. AI-assisted coding was used (Claude Code); both team members have reviewed the code.
