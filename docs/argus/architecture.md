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
| `record(call, event)` | `audit.py` | after every call, including blocked and unverified ones | appends a signed, hash-chained record |

## The decision, step by step

1. **Identity** (kit). The bearer token must be an agent's token from `agents.yaml` *and* match the claimed
   `X-Sentinel-Agent`. Otherwise: BLOCK, "unverified agent identity", recorded with the claimed agent.
2. **System state.** No valid policy → only public reads (SYS-1). Audit log not writable → block every write,
   egress and sensitive read (SYS-2).
3. **Least privilege.** `policy.yaml` lists, per agent, the tools it may use (`allow`), tools that are flagged
   (`monitor`) or always need approval (`step_up`). Unlisted tool → BLOCK (LP-3). Unlisted agent → public reads
   only (LP-1). Written per-resource rules (`resource_rules`) → BLOCK for anyone not listed (RES-1).
4. **Argument rules** (per tool): document classification and owner (DOC-1..5), bucket ACLs (CLOUD-1/2), role
   policies (IAM-1/2), HR fields (HR-1, defensive only: the kit's tool cannot change salary), payment consistency (PAY-1), email (MAIL-1..5), ticket replies
   (TICKET-1..3), web fetches (WEB-1..3).
5. **Origin rule** (ORIGIN-1/2): for the tools in `origin_checks`, where did the payment account, outside
   recipient, URL host or role name come from?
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
9. **Explanation**: every non-ALLOW reason ends with `| Remediation: …` for the deciding rule (`explain.py`
   has one per rule id). The audit record adds `policy_ids`, `remediation`, `trust_score` and `signals`.
10. **Step-up**: the kit asks the approver; ARGUS gives the whole exchange one 25 s deadline (below the runner's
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
`claimed_agent`, `policy_ids`, `remediation`, `trust_score`, `signals`, `prev_hash`, `hash` (SHA-256 of the canonical JSON of the record) and `sig` (Ed25519 over the
hash). The signing key is generated at start-up and kept only in memory; its public key is written to
`audit.jsonl.pub` and its SHA-256 fingerprint is printed to stdout. `audit.jsonl.head` holds the signed record
count and last hash, so removing records from the end is detected. A previous session's log is kept under a
timestamped name and the new chain starts from its last hash.

## Runtime policy changes

The kit re-reads the catalogue on every call (new agents, reclassified resources). ARGUS re-reads `policy.yaml`
when its modification time changes, checked on every call; a broken file is rejected and the last good policy
stays. Each load, reload (with the file's SHA-256 and the changed keys) and rejection is a signed audit record
(`agent: argus`, `tool: policy.reload`, POLICY-1/2). Written rules such as "only HR may read DOC-120" are
expressed as `resource_rules`; measured live: the rule blocked the next call, and removing it allowed the one
after (`argus-evidence/policy-reload-demo/`).

## Performance and scaling

Measured in-process on broker code 11ee7bf (no network): `decide()` 0.06 ms p50 (0.02 ms for a write with the
data-flow check); `inspect()` 0.6 ms for a one-record result and 9.5 ms for a 20-record result, of which about 8 ms is parsing the YAML result twice with the
pure-Python loader. Parsing once with the C loader is the obvious next optimisation. The broker kit runs each
hook in a worker thread, so a slow hook does not stall other connections.

Run state lives in the broker's memory, keyed by run, so one ARGUS instance holds a run's state. To scale out,
route each run id to the same instance (consistent hashing on `X-Sentinel-Run`) or move run state to a shared
store such as Redis; the audit log would then need one chain per instance, each with its own key and
fingerprint. Not implemented.
