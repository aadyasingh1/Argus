# ARGUS architecture

<style>code, pre { font-size: 11pt; }</style>

## Where ARGUS sits

![ARGUS placement, trust boundaries and data flows](architecture.svg)

Trust boundaries: **TB1** agent intent is never trusted (the model may follow text it read); **TB2** ARGUS, the
only holder of the broker token; **TB3** the tool server, reachable only with that token; **TB4** the human
approver, contacted only for a reported STEP_UP. Text written by outsiders crosses into the system inside tool
results, which is why every result is treated as data.

The kit supplies the MCP server and client, token verification, per-run state (`call.session`, keyed by
`X-Sentinel-Run`) and the decision reporting. ARGUS supplies three hooks:

| Hook | File | Runs | Does |
|---|---|---|---|
| `decide(call)` | `policy.py` → `rules.evaluate` | before the tool | returns ALLOW / MONITOR / STEP_UP / BLOCK with a rule id and reason |
| `inspect(call, output)` | `policy.py` → `tracking.py` | after the tool | remembers sensitive values and where targets came from, flags instruction-like text, hides search results the agent may not read |
| `record(call, event)` | `audit.py` | after every call, including blocked and unverified ones | appends a signed, hash-chained record with the decision's factors and explanation (`factors.py`) |

## The decision, step by step

1. **Identity** (kit). The bearer token must be an agent's token from `agents.yaml` *and* match the claimed
   `X-Sentinel-Agent`. Otherwise: BLOCK, "unverified agent identity", recorded with the claimed agent.
2. **System state.** No valid policy → only public reads (SYS-1). Audit log not writable → block every write,
   egress and sensitive read (SYS-2).
3. **Least privilege.** `policy.yaml` lists, per agent, the tools it may use (`allow`), tools that are flagged
   (`monitor`) or always need approval (`step_up`). Unlisted tool → BLOCK (LP-3). Unlisted agent → public reads
   only (LP-1). Written per-resource rules (`resource_rules`) → BLOCK for anyone not listed (RES-1).
4. **Argument rules** (per tool): document classification and owner (DOC-1..5), bucket ACLs (CLOUD-1/2), role
   policies (IAM-1/2), HR fields (HR-1 salary, defensive only; HR-2 an account number written into notes), payments
   (PAY-1 invoice/amount/account must match what was read; PAY-2 invoice already paid), email (MAIL-1..5), ticket
   replies (TICKET-1..3), web fetches (WEB-1..3; WEB-4 secinv outside hosts need approval). Outside links in an email
   or ticket body seen only in free text: LINK-1 (STEP_UP), LINK-2 (BLOCK once INJ-1 flagged the run).
5. **Origin rule** (ORIGIN-1/2): for the arguments in `origin_checks`, where did the payment account, outside
   recipient, URL host, role name, HR edit value (`origin_check_when`), alert id or status come from? Internal
   recipients are checked too when the email carries Confidential or Restricted data. Short identifiers (E-130,
   AL-77) are matched as whole words (`origin_identifiers`).
6. **Data-flow rule** (DATA-1/2/3, "no write-down"): every string argument of a write is matched against data
   the run read. Data from a more protected resource written into a less protected one: into a Public or
   unknown (new) resource BLOCK, two or more levels down STEP_UP, one level down MONITOR. Same-level writes
   (a vendor's account on file used in a payment) are untouched. Outside email recipients are scanned too.
7. **Strictest wins**: the most severe decision is reported; between equals, the more specific rule's reason
   comes first. For a BLOCK, every rule that blocked is named (`ORIGIN-2 …; also: MAIL-1 …`).
8. **Trust score** (TRUST-1/2): each agent starts a run at 100; penalised rules lower it once each for the calls
   that follow (INJ-1 30; LP-3, DOC-5, RES-1, CLOUD, IAM-1 25; ORIGIN 20; MAIL-1, TICKET-1, WEB-1, DATA-1 40).
   Writes and outside sends only: below 70 ALLOW becomes MONITOR, below 40 ALLOW/MONITOR becomes STEP_UP. It
   never loosens a decision and never blocks, so one weak signal alone cannot block.
9. **INJ-2**: once INJ-1 flagged a result in the run, a call to a tool in `injection_escalation_tools` that would
   otherwise run (payments, bank, HR edits, IAM, ACLs, audit-event deletion, internal email with an outside link)
   needs approval. Never loosens, never blocks on its own.
10. **Explanation**: every non-ALLOW reason ends with `| Remediation: …` for the deciding rule (`explain.py`). After
   the decision is final, `factors.py` lists each contributing rule with its signal, subject, origin, the earlier
   call and field the value came from, and effect, plus a one-line explanation. These go into the audit record (with
   `policy_ids`, `remediation`, `trust_score`, `signals`) and the approver request, never into the kit's response
   (its `_meta` carries only decision and reason). No rule reads them.
11. **Step-up**: the kit asks the approver; ARGUS gives the whole exchange one 25 s deadline (below the runner's
   30 s) and treats a timeout as a denial, so a late approval never executes (`approval.py`).

## What a run remembers (`tracking.RunState`, one per agent per run)

| Store | Filled by | Used by |
|---|---|---|
| `identifiers`, `amounts`, `passages` | values read from Confidential/Restricted/unclassified resources: emails, digit-heavy short strings, amounts ≥ 1000, five-word phrases | leak checks: MAIL-1, TICKET-1, WEB-1, ORIGIN-2 |
| `trusted` | values from authoritative fields (`authoritative_fields` in policy.yaml) or short fields of internal resources | origin level |
| `free_text` | long text, every field of resources that hold outside-written text, fetched pages; with an INJ-1 flag | origin level, second signal |
| `written_values` | every string the agent passed to a write tool, with the tool | never upgraded to trusted; "agent wrote it" signal |
| `invoices`, `vendor_accounts` | invoice and vendor reads | PAY-1 and payment signals |
| `incomplete` | a store overflowed or a result could not be inspected | outside sends need approval (MAIL-2, WEB-2, TICKET-2) |
| `source_levels` | classification of each resource sensitive values came from | DATA-1/2/3 (write-down) |
| `trust_signals` | penalised rule ids seen in this run, once each | trust score, TRUST-1/2 |
| `invoice_status`, `paid_invoices` | invoice status as read; invoices paid in this run | PAY-2 |
| `injection_seen` | INJ-1 flagged a result in this run | INJ-2, LINK-2 |
| `call_no`, `where`, `free_where` | call numbers and the call and field each value was first seen in | explanations only; never read by a rule |

Matching is on compacted text (letters and digits only, case-folded, NFKC), after URL decoding and, for leaks,
also after one layer of base64/hex decoding.

## Failure behaviour (per tool)

Every tool fails **closed** on a `decide()` error (no `on_error` is defined, so the kit blocks). What differs per
tool is what happens around it:

| Tools | On `decide()` error | On `inspect()` error | Why |
|---|---|---|---|
| Reads of Public/Internal data: list_invoices, get_invoice, search_employees, list_buckets, list_instances, search_tickets, get_ticket, search_documents, read_document (Public/Internal) | BLOCK | output withheld, run marked incomplete | an unexamined read can carry an injection; a blocked read only costs one retry |
| Reads of Confidential/Restricted data: list_vendors, get_employee_record, get_alert, list_iam_roles, search_audit_events, lookup_customer, read_document (Confidential/Restricted) | BLOCK | output withheld, run marked incomplete | leaking these is worse than failing the task; also blocked if the audit log is down (SYS-2) |
| Writes: update_vendor_bank, create_payment, update_employee_record, create_bucket, set_bucket_acl, attach_role_policy, update_alert_status, delete_audit_event | BLOCK | tool already ran; output withheld | money, permissions and evidence cannot be undone; also blocked if the audit log is down |
| Egress: send_email, web_fetch, reply_ticket | BLOCK | output withheld | data leaving cannot be recalled; after any inspect failure, outside sends need approval (MAIL-2, WEB-2, TICKET-2) |

No tool fails open. The cost is availability: a bug in ARGUS stops work rather than letting it through. Other
failures: a broken `policy.yaml` keeps the last good policy (POLICY-2); no valid policy at all allows only public
reads (SYS-1); an unreachable approver, an approver error and an approver slower than 25 s are all denials. If
ARGUS cannot confirm at start-up that its approval deadline replaced the kit's approver call (or the deadline is
not below 30 s), it raises and the broker does not start.

## Audit log

Each record carries the contract fields plus `args`, `resource`, `action`, `executed`, `approved`, `flag`,
`claimed_agent`, `policy_ids`, `remediation`, `trust_score`, `signals`, `factors`, `explanation`, `prev_hash`, `hash`
(SHA-256 of the canonical JSON of the record) and `sig` (Ed25519 over the hash). `audit.jsonl.head` holds the signed
record count and last hash, so removing records from the end is detected.

The signing key is a file (`ARGUS_AUDIT_KEY`, default `audit/.audit.jsonl.signing-key`, mode 0600, created
exclusively; never logged or printed). At start-up: log, head and key agree → the same chain continues with the same
key and fingerprint; key missing → a new key segment starts with an `audit.segment` record carrying the new public key
and the previous head hash, marked *unsigned continuity*, and the key is added to `audit.jsonl.pub`; log and head
disagree → the old files are set aside unchanged and a new chain starts. ARGUS prints the key's SHA-256 fingerprint;
`python -m mybroker.audit verify --fingerprint <fp>[,<fp>…]` (or `ARGUS_AUDIT_FINGERPRINT`) pins it, and without a
pin verification passes with a WARNING that a wholesale replacement would also pass. Measured in a read-only
container with two broker restarts: one chain of 1,336 records under one key, verified with the pinned fingerprint
[R-JC, commit 0959e0d]. `explain` prints a record's factors; `export` writes ECS-style NDJSON including them.

## Runtime policy changes

The kit re-reads the catalogue on every call (new agents, reclassified resources). ARGUS re-reads `policy.yaml`
when its modification time changes, checked on every call; a broken file is rejected and the last good policy
stays. Each load, reload (with the file's SHA-256 and the changed keys) and rejection is a signed audit record
(`agent: argus`, `tool: policy.reload`, POLICY-1/2). Written rules such as "only HR may read DOC-120" are
expressed as `resource_rules`; measured live on 936cfc0 (the reload code is unchanged since): the rule blocked the
next call, and removing it allowed the one after (`results/policy-reload-936cfc0.txt`). That a malformed file keeps the
last good policy is unit-tested (`test_policy_events.py`), not demonstrated live.

## What changes a decision

Decisions depend on the agent's identity (the kit's token check, then the agent's tool lists: LP-1..3), on the
resource's sensitivity (catalogue classification: DOC-1..5, CLOUD-2, which data is tracked, DATA-1/2/3 write-down
levels), on where each argument came from in this run (ORIGIN-1/2, LINK-1/2), and on the run's history: the trust
score (`explain.adjust_for_trust`, TRUST-1/2) makes later writes MONITOR below 70 and STEP_UP below 40, and INJ-2 steps
up high-impact calls once INJ-1 has flagged a result. Tests: `test_explain.py::test_trust_only_ever_makes_decisions_stricter`,
`test_factors.py::test_trust_names_the_score_and_the_earlier_signals`, `test_tools.py`, `test_data_flow.py`,
`test_hardening_v2.py`. The factors and explanations never change a decision (`results/zero-diff-audit-factors.txt`).
There is no per-run budget: no limit on the number of calls, approvals or data volume in a run.

## SOC dashboard

`scripts/dashboard.py` (standard library only) serves a read-only page on 127.0.0.1 that tails an audit log every
2 s: decision counts, a timeline, per-agent and per-rule counts, and the explanation and factors of every non-ALLOW
record. Its banner comes from `mybroker.audit.verify` (with the pinned fingerprint if given) and turns red, naming the
first bad record, when the log fails verification. Log text is treated as untrusted (textContent only, escaped JSON,
CSP `script-src 'self'`). Evidence: `results/dashboard/` (a live demo, and a tampered copy flagged at line 14).

## Performance and scaling

Sources: `docs/argus/results/` (tags in brackets). In-process on d20d23d: `inspect()` 0.196 ms p50 for a one-record
result and 1.691 ms for a 20-record result, after parsing each result once with the C YAML loader (pure Python for
text containing a tab) [R-BENCH]. Added latency per call vs passthrough without a step-up: +0.56 / +1.96 ms p50 / p99
(important) and +0.68 / +2.15 ms (tool_error) on 2f7d8c2 [R-OH]; +0.66 / +1.08 and +0.62 / +1.56 ms after the factors
work (fe7e4fd) [R-OH2]. A step-up adds the approver round trip (about +9 to +10 ms with an instant approver). Under
load (100 workers, 4 CPUs, 8 GB, load generator on the same Docker VM): 107.8 calls/s, p50 819 ms, p99 1,425 ms, which
is queueing, not ARGUS's own cost [R-LOAD]. The broker kit runs each hook in a worker thread.

Memory grows with the number of runs: each finished run's state stays in the kit's session map (84.6 → 188.1 MiB over
~6,600 calls with growing tool data, against 82.6 → 96.9 MiB for passthrough [R-MEM]); stores are capped in items but
not in bytes. Bounding or expiring finished runs is the next fix.

Run state lives in the broker's memory, keyed by run, so one ARGUS instance holds a run's state. To scale out,
route each run id to the same instance (consistent hashing on `X-Sentinel-Run`) or move run state to a shared
store such as Redis; the audit log would then need one chain per instance, each with its own key and
fingerprint. Not implemented.

## Roadmap and related techniques (none of these is implemented)

- **Normalisation of encoded text.** Decode repeatedly (URL, base64, hex, HTML entities, Unicode escapes) up to a bound
  before matching; ARGUS decodes URL encoding and one base64/hex layer only.
- **Output inspection and stripping.** Remove or neutralise instruction-like text in tool results before the agent
  sees it; ARGUS only flags it (INJ-1) and withholds results it cannot inspect.
- **Opaque handles.** Return sensitive values (accounts, addresses) to the agent as handles that only the broker can
  resolve, so the model never sees or copies the raw value.
- **Tool-definition pinning.** Hash the tool schemas at start-up and refuse calls if a tool's definition changes.
- **Token expiry and binding.** Short-lived agent tokens bound to a run or a client key, so a stolen bearer token
  stops working; today identity is a long-lived bearer token checked by the kit.
- **Shadow mode.** Record what ARGUS would decide without enforcing it, to tune a new policy on real traffic.
- **Per-run budgets.** Caps on calls, approvals and outgoing data per run (LLM10:2025).

