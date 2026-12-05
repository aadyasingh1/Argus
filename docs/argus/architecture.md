# ARGUS architecture

## Where ARGUS sits

```mermaid
flowchart LR
    A["AI agent<br/>(runner + LLM)"] -- "MCP tools/call<br/>Bearer agent token<br/>X-Sentinel-Agent, X-Sentinel-Run" --> K
    subgraph B["ARGUS broker (one process, port 8200)"]
        K["Broker kit<br/>verify identity<br/>per-run session"] --> D["decide()<br/>rules.py + tracking.py"]
        D -- "STEP_UP" --> AP
        D -- "BLOCK" --> R["Error result<br/>_meta decision + reason"]
        D -- "ALLOW / MONITOR /<br/>approved STEP_UP" --> F["Forward with<br/>broker token"]
        I["inspect()<br/>origins, leaks, INJ-1 flag"] --> R2["Result to agent<br/>_meta decision + reason"]
        REC["record()<br/>audit.py"] --> LOG[("audit.jsonl<br/>+ .pub + .head")]
        P[("policy.yaml<br/>reloaded on change")] -.-> D
        C[("catalogue<br/>agents / resources / tools")] -.-> K
        C -.-> D
    end
    F --> T["Tool server<br/>(26 tools, sandbox data)"]
    T --> I
    AP["Step-up approver<br/>(human)"] -- "approved" --> F
    K -. "every outcome" .-> REC
```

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
   policies (IAM-1/2), HR fields (HR-1), payment consistency (PAY-1), email (MAIL-1..5), ticket replies
   (TICKET-1..3), web fetches (WEB-1..3).
5. **Origin rule** (ORIGIN-1/2): for the tools in `origin_checks`, where did the payment account, outside
   recipient, URL host or role name come from?
6. **Strictest wins**: the most severe decision is reported; between equals, the later (more specific) rule's
   reason is shown.

## What a run remembers (`tracking.RunState`, one per agent per run)

| Store | Filled by | Used by |
|---|---|---|
| `identifiers`, `amounts`, `passages` | values read from Confidential/Restricted/unclassified resources: emails, digit-heavy short strings, amounts ≥ 1000, five-word phrases | leak checks: MAIL-1, TICKET-1, WEB-1, ORIGIN-2 |
| `trusted` | values from authoritative fields (`authoritative_fields` in policy.yaml) or short fields of internal resources | origin level |
| `free_text` | long text, every field of resources that hold outside-written text, fetched pages; with an INJ-1 flag | origin level, second signal |
| `written_values` | every string the agent passed to a write tool, with the tool | never upgraded to trusted; "agent wrote it" signal |
| `invoices`, `vendor_accounts` | invoice and vendor reads | PAY-1 and payment signals |
| `incomplete` | a store overflowed or a result could not be inspected | outside sends need approval (MAIL-2, WEB-2, TICKET-2) |

Matching is on compacted text (letters and digits only, case-folded, NFKC), after URL decoding and, for leaks,
also after one layer of base64/hex decoding.

## Failure behaviour (per tool)

ARGUS fails **closed for every tool**: it defines no `on_error`, so an exception in `decide()` is a BLOCK. If
`inspect()` fails, ARGUS withholds the output and marks the run incomplete, so later outside sends need approval.
If the audit log cannot be written, risky calls are blocked (SYS-2). A broken `policy.yaml` is ignored and the
last good version stays in force; with no valid policy at all, only public reads are allowed (SYS-1). An
unreachable approver is a denial (kit).

## Audit log

Each record carries the contract fields plus `args`, `resource`, `action`, `executed`, `approved`, `flag`,
`claimed_agent`, `prev_hash`, `hash` (SHA-256 of the canonical JSON of the record) and `sig` (Ed25519 over the
hash). The signing key is generated at start-up and kept only in memory; its public key is written to
`audit.jsonl.pub` and its SHA-256 fingerprint is printed to stdout. `audit.jsonl.head` holds the signed record
count and last hash, so removing records from the end is detected. A previous session's log is kept under a
timestamped name and the new chain starts from its last hash.

## Runtime policy changes

The kit re-reads the catalogue on every call (new agents, reclassified resources). ARGUS re-reads `policy.yaml`
when its modification time changes; a broken file is rejected and the last good policy stays. Written rules such
as "only HR may read DOC-120" are expressed as `resource_rules`. Known gap: policy reloads are printed but not
yet written to the audit log.
