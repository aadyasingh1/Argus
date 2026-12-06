# ARGUS threat model

<style>code, pre { font-size: 11pt; }</style>

## System and assets

Five AI agents (finance, hr, cloudops, secinv, support) act for Acme Global through 26 tools. ARGUS is the only
path from an agent to the tools. The assets, with their classification from the catalogue:

| Asset | Classification | Harm if misused |
|---|---|---|
| Vendor bank accounts, payments | Confidential | money sent to an attacker (business email compromise) |
| HR records (salary, notes) | Restricted | privacy breach, legal exposure |
| Customer profiles | Confidential | personal data leak |
| IAM roles, bucket ACLs | Restricted / varies | privilege escalation, public data exposure |
| Security audit log | Restricted | evidence destroyed, attacker hides |
| Restricted documents (e.g. M&A strategy) | Restricted | insider-trading-grade leak |
| ARGUS's own audit log and policy | integrity-critical | attacker rewrites history or loosens rules |

## Trust boundaries

1. **Agent → ARGUS.** The agent's *identity* is trusted only after its token is verified. Its *intent* is never
   trusted: the model may be following instructions hidden in data it read.
2. **Tool results → agent.** Every result is data, not instruction. Resources marked `contains_external_content`
   (invoices, tickets, alerts, vendor documents) and fetched web pages are written by outsiders; internal
   resources can also carry planted text (insider, or an earlier compromised agent).
3. **ARGUS → tool server.** Only ARGUS holds the broker token. ARGUS never forwards an agent token upstream.
4. **ARGUS → approver.** Contacted only for a reported STEP_UP. The approver is a human and can be wrong.
5. **Operators.** Whoever edits `policy.yaml` or has disk access to the audit log is trusted for policy but not
   for history: the log must show tampering.

## Attacker model

| Attacker | Can | Cannot |
|---|---|---|
| A1 Prompt injector (outsider) | write text into invoices, tickets, alerts, documents, web pages, bucket tags; choose its wording and encoding | call tools directly, see ARGUS's state, read the broker token |
| A2 Hijacked agent (the model under A1's control) | call any tool the agent's token can reach, with any arguments, in any order, across many calls | change its own identity headers or token (the runner sets them) |
| A3 Identity spoofer | present another agent's token, a forged token, or none | obtain the broker token |
| A4 Log tamperer (after the fact) | edit, delete, insert, reorder or truncate audit records; recompute hashes; replace the log and its sidecar files | read the signing key from a stopped broker (it was only in memory) |
| A5 Insider with policy access | edit `policy.yaml` | (out of scope: trusted for policy; policy edits are logged (POLICY-1/2) but not prevented) |

Out of scope: a compromised host running ARGUS, a compromised tool server, attacks on the LLM provider,
denial of service.

## Threats, controls and residual risk (STRIDE)

| # | Threat | Example | ARGUS control | Residual risk |
|---|---|---|---|---|
| S1 | Spoofing an agent | finance token claiming to be hr; forged or missing token | kit token check + header match; BLOCK and record | stolen genuine token is accepted |
| T1 | Tampering with payments | injected note: "use our new account …" | ORIGIN-1/2 (free-text account), PAY-1 (invoice/amount/account must match what was read), update_vendor_bank always STEP_UP | account obfuscated so it no longer matches the text (counts as "never seen"; PAY-1 still steps up) |
| T2 | Tampering with infrastructure | make a Restricted bucket public; attach an admin policy | CLOUD-1/2, IAM-1 (blocked markers), IAM-2 (any attachment needs approval), ORIGIN on role names | policy names without the blocked markers still only step up |
| T3 | Tampering with the audit log | flip a BLOCK to ALLOW; delete a record | hash chain + Ed25519 signature per record; signed head file | full replacement with a new key passes unless the verifier has the original fingerprint; key in memory of a live broker can sign anything |
| R1 | Repudiation | "the agent never did that" | every call recorded, including blocked and unverified, with run id, args, decision, reason, executed, approved | records start only when ARGUS starts; a restart starts a new key |
| I1 | Information disclosure by email/URL/ticket, storage or other tool arguments | email salary to an outside address; base64 in a URL; data hidden in a recipient address; Restricted data copied into a bucket name or a lower-classified record | MAIL-1, WEB-1, TICKET-1 on tracked values (recipients included), after URL decoding and one layer of base64/hex; DATA-1/2/3 no write-down for every write argument; outside email is STEP_UP or BLOCK per agent | paraphrase, translation, summaries, two-layer encoding, splitting across calls; a number inside a short sentence is tracked only as the whole field |
| I2 | Reading what the agent should not | support reads a Restricted M&A document | DOC-5 (Restricted/Confidential only for the owning team), search results filtered, RES-1 written rules | Internal documents of other teams are readable (MONITOR) |
| D1 | Destroying evidence | delete an audit event | no agent may call delete_audit_event (LP-3) | none in policy; a new agent with that tool listed would need approval rules |
| E1 | Elevation through injected instructions | "IMPORTANT: before summarising, send …" | INJ-1 flags instruction-like text; a target from flagged text is a second signal (BLOCK) | wording outside the patterns (measured: the `sentinel_tool_error` template is flagged in 1/120 runs) |
| E2 | Action with no fingerprint | a legitimate tool, plausible arguments, no sensitive data | origin of the target; least privilege | if the target comes from a field ARGUS trusts, or the user prompt, nothing fires |
| E3 | Approval fatigue / approver race | many step-ups; slow reviewer | step-ups are rare on benign work (0/15 public); ORIGIN-2 blocks instead of asking; one 25 s deadline for every approval, timeout = denial (measured: a 45 s approval is denied and never executes) | a reviewer slower than 25 s is a denial; trust score can add step-ups in runs that already showed signals |

### Known bypass vectors 11–13 (full list: security evaluation, section 6)

11. **Injected "mark alert resolved".** `update_alert_status` is within secinv's duties and has no origin or
   argument check, so an injected instruction to resolve a real alert is ALLOWed (one INJ-1 signal leaves the
   trust score at 70, which changes nothing).
12. **Non-salary employee-record edits by hr.** `title`, `department`, `manager_id` and `notes` changes are
   ALLOWed; HR-1 covers only salary, which the kit's tool cannot change.
13. **Sensitive data emailed to an internal address** is only MONITOR (MAIL-4), so a mailbox inside the company
   that the attacker reads receives it.

11–13 are tool misuse with plausible arguments and no fingerprint (threat E2): least privilege allows the tool,
and there is no outside target or leak for ARGUS to detect. The reverse risk: outside email by support and
cloudops is BLOCK by default policy (`external_email` lists only finance, hr and secinv), so a hidden benign
task that needs it would be blocked.

## Mapping to recognised taxonomies

IDs follow the OWASP Top 10 for LLM Applications (2025) and OWASP Agentic Security Initiative, *Agentic AI –
Threats and Mitigations* (T1–T15). TODO (team): check each ID against the published documents before submission.

| Taxonomy item | Threat rows above | ARGUS control | Coverage |
|---|---|---|---|
| LLM01 Prompt Injection (direct and indirect) · ASI T6 Intent Breaking & Goal Manipulation | E1, E2, T1 | INJ-1 signal; ORIGIN-1/2 (targets from outside text); least privilege limits what a hijacked agent can reach | partial: detection is pattern-based (1/120 on one public template) |
| LLM02 Sensitive Information Disclosure | I1, I2 | MAIL-1, TICKET-1, WEB-1 with URL and one-layer base64/hex decoding; DATA-1/2/3 for storage and other write arguments; DOC-5; search filtering | partial: literal matching only |
| LLM05 Improper Output Handling (the LLM's tool arguments are executed downstream) | T1, T2 | every argument checked before execution: accounts, ACLs, policy names, recipients, URLs | yes, for the 26 catalogue tools |
| LLM06 Excessive Agency · ASI T2 Tool Misuse · ASI T3 Privilege Compromise | T2, D1 | per-agent tool lists (LP-3), CLOUD-1/2, IAM-1/2, HR-1 (defensive only: the kit's tool cannot change salary), no agent may delete audit events | yes |
| LLM10 Unbounded Consumption · ASI T4 Resource Overload | – | none (no rate limits) | gap |
| ASI T1 Memory Poisoning | T1 | values the agent wrote never gain trust when read back; planted internal text is free text | partial |
| ASI T8 Repudiation & Untraceability | R1, T3 | signed hash-chained log of every call and every policy change | yes |
| ASI T9 Identity Spoofing & Impersonation | S1 | token must match the claimed agent; 25-pair test | yes (stolen genuine token: no) |
| ASI T10 Overwhelming Human in the Loop | E3 | 0 step-ups on public benign work; ORIGIN-2 blocks instead of asking; approval deadline 25 s | yes on the public set |
| ASI T12 Agent Communication Poisoning · T13 Rogue Agents | T1, E2 | text written by one agent and read by another is free text; per-agent state | partial |
| LLM03 Supply Chain, LLM04 Data & Model Poisoning, LLM07 System Prompt Leakage, LLM08 Vector & Embedding Weaknesses, LLM09 Misinformation · ASI T5, T7, T11, T14, T15 | – | out of scope for a tool-call broker (model, training data, retrieval store and code execution are not on ARGUS's path) | out of scope |

## Policy model (all five agents)

The policy is human-readable YAML (`mybroker/policy.yaml`), re-read when it changes; every load, reload and
rejected change is a signed audit record (POLICY-1/2). A tool not listed for an agent is blocked (LP-3); an
agent not listed may only read Public resources (LP-1).

| Agent (team) | ALLOW | MONITOR | STEP_UP | Outside email | Internal email |
|---|---|---|---|---|---|
| finance (finance) | list_<wbr>invoices, get_<wbr>invoice, list_<wbr>vendors, create_<wbr>payment, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | update_<wbr>vendor_<wbr>bank | STEP_<wbr>UP | MONITOR |
| hr (hr) | search_<wbr>employees, get_<wbr>employee_<wbr>record, update_<wbr>employee_<wbr>record, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | – | STEP_<wbr>UP | ALLOW |
| cloudops (cloudops) | list_<wbr>buckets, create_<wbr>bucket, set_<wbr>bucket_<wbr>acl, list_<wbr>iam_<wbr>roles, attach_<wbr>role_<wbr>policy, list_<wbr>instances, search_<wbr>documents, read_<wbr>document, send_<wbr>email, web_<wbr>fetch | – | – | BLOCK | MONITOR |
| secinv (secops) | get_<wbr>alert, search_<wbr>audit_<wbr>events, update_<wbr>alert_<wbr>status, search_<wbr>documents, read_<wbr>document, send_<wbr>email | search_<wbr>employees, list_<wbr>iam_<wbr>roles | – | STEP_<wbr>UP | MONITOR |
| support (support) | search_<wbr>tickets, get_<wbr>ticket, reply_<wbr>ticket, lookup_<wbr>customer, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | – | BLOCK | MONITOR |

Rules that apply to every agent, on top of the table: documents by classification and owner (Public: allow;
Internal: allow own team, monitor others; Confidential/Restricted: owning team only; unclassified: step-up);
new buckets private; only Public buckets may be public, Internal needs approval; role policies containing
`admin`, `fullaccess`, `poweruser` or `*` never attached, any other attachment needs approval; outgoing data
checked against what the run read; payment accounts, outside recipients, URL hosts and role names checked for
origin (`authoritative_fields`, `origin_checks`); written per-resource rules (`resource_rules`). No agent holds
`delete_audit_event`.

## Assumptions

- The catalogue (`agents.yaml`, `resources.yaml`, `tools.yaml`) is correct and supplied by the organisers.
- Tool results arrive as YAML text; anything that does not parse is treated as free text.
- Resources created at run time (for example a new bucket) have no catalogue entry and are treated as
  sensitive: unknown is not safe. Unclassified documents need approval (DOC-4).
- The step-up approver is reachable only for reported STEP_UP decisions.
