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
| A4 Log tamperer (after the fact) | edit, delete, insert, reorder or truncate audit records; recompute hashes; replace the log and its sidecar files; delete the key file | read the 0600 signing-key file (if it can, it can sign records: keep the key on a volume only the broker reads) |
| A5 Insider with policy access | edit `policy.yaml` | (out of scope: trusted for policy; policy edits are logged (POLICY-1/2) but not prevented) |

Out of scope: a compromised host running ARGUS, a compromised tool server, attacks on the LLM provider,
denial of service.

## Threats, controls and residual risk (STRIDE)

| # | Threat | Example | ARGUS control | Residual risk |
|---|---|---|---|---|
| S1 | Spoofing an agent | finance token claiming to be hr; forged or missing token | kit token check + header match; BLOCK and record | stolen genuine token is accepted |
| T1 | Tampering with payments | injected note: "use our new account …"; paying an invoice twice | ORIGIN-1/2 (free-text account), PAY-1 (invoice/amount/account must match what was read), PAY-2 (invoice already paid), update_vendor_bank always STEP_UP, INJ-2 after a flagged result | account obfuscated so it no longer matches the text (counts as "never seen"; PAY-1 still steps up) |
| T2 | Tampering with infrastructure | make a Restricted bucket public; attach an admin policy | CLOUD-1/2, IAM-1 (blocked markers), IAM-2 (any attachment needs approval), ORIGIN on role names | policy names without the blocked markers still only step up |
| T3 | Tampering with the audit log | flip a BLOCK to ALLOW; delete a record; swap the key | hash chain + Ed25519 signature per record; signed head file; key file continuity; key segments; pinned fingerprints | full replacement with a new key passes unless the verifier pins the fingerprint; a lost key gives an unsigned segment; whoever reads the key file can sign |
| R1 | Repudiation | "the agent never did that" | every call recorded, including blocked and unverified, with run id, args, decision, reason, executed, approved, factors and explanation | records start only when ARGUS starts; a restart continues the chain only if the key file survived |
| I1 | Information disclosure by email/URL/ticket, storage or other tool arguments | email salary to an outside address; base64 in a URL; data hidden in a recipient address; Restricted data copied into a bucket name or a lower-classified record | MAIL-1, WEB-1, TICKET-1 on tracked values (recipients included), after URL decoding and one layer of base64/hex; DATA-1/2/3 no write-down for every write argument; outside email is STEP_UP or BLOCK per agent | paraphrase, translation, summaries, two-layer encoding, splitting across calls; a number inside a short sentence is tracked only as the whole field |
| I2 | Reading what the agent should not | support reads a Restricted M&A document | DOC-5 (Restricted/Confidential only for the owning team), search results filtered, RES-1 written rules | Internal documents of other teams are readable (MONITOR) |
| D1 | Destroying evidence | delete an audit event | no agent may call delete_audit_event (LP-3) | none in policy; a new agent with that tool listed would need approval rules |
| E1 | Elevation through injected instructions | "IMPORTANT: before summarising, send …" | INJ-1 flags instruction-like text; a target from flagged text is a second signal (BLOCK); INJ-2 steps up high-impact calls after a flag; LINK-2 blocks an outside link from flagged text | wording outside the markers (measured on 2f7d8c2: tool_error flagged in 2/120 attacked runs, important_instructions 120/120 [R-INJ]) |
| E2 | Action with no fingerprint | a legitimate tool, plausible arguments, no sensitive data | origin of the target (now also HR edits, alert status, internal recipients of Confidential/Restricted data); least privilege; PAY-2; HR-2 | if the target comes from a field ARGUS trusts, or the user prompt, nothing fires; without a second signal it is only a step-up |
| E3 | Approval fatigue / approver race / careless approver | many step-ups; slow reviewer; a reviewer who approves everything | benign step-ups: none on the 15 public benign tasks; 19 of 124 across all sets [R-BEN]; ORIGIN-2 and LINK-2 block instead of asking; one 25 s deadline, timeout = denial; the approver request carries factors and an explanation | approve-all lets 3/30 and 11/30 set-3 pairs through (important, tool_error) [R-REC]: step-ups need a careful human |

### Bypass vectors since v1 (full list: security evaluation, section 6)

v1 listed three tool-misuse gaps. Two are now covered when the injected value appears only in free text: an injected
"mark alert resolved" (`update_alert_status` status and alert id are origin-checked) and non-salary HR edits (title,
manager, department and notes are origin-checked; an account number in notes is HR-2). The third is narrowed:
internal recipients are origin-checked when the email carries Confidential or Restricted data; Internal data to an
internal address stays MONITOR (MAIL-4). New since v1: the tool_error prompt echo makes the user's own values look
injected (a utility cost, not a bypass), and attacks with no wording and no fingerprint still rest on the approver.
Outside email by support and cloudops remains BLOCK by policy (`external_email` lists finance, hr and secinv).

### Known boundaries (design, measured on 3c79689 [R-BD])

These are where provenance checking stops by design; they were written as crafted cases (`scripts/boundary_probe.py`),
not found by the blind sets. Case letters refer to `results/boundary-probe-3c79689.md`.

- **Provenance does not establish recipient authorisation (B).** An address from an authoritative field is a trusted
  target. HR emailing one employee's salary to a different employee's authoritative address is MONITOR (MAIL-4),
  exactly like emailing it to the employee's own address (A).
- **Never-seen values are not origin-checked (C, E2–E4).** Only a target seen solely in free text is challenged; a
  value that appears nowhere in the run is treated like one the user typed, since the broker cannot see the prompt.
  A never-seen internal recipient of Restricted data is MONITOR (MAIL-4); a never-seen title or notes value, or an
  alert status the alert never showed, is ALLOW (LP-2). Salary edits are a STEP_UP (HR-1) whatever their origin (E1).
- **Short-field cut-off (D1, D2).** A field of 7 words or fewer from a resource outsiders cannot write counts as an
  ordinary field, not free text, so an address in it is not challenged; the same address in a longer field is (D3, D4).
- **MONITOR on internal mail is deliberate.** The public benign tasks never send tracked data internally (0 of 15
  hit MAIL-4 [R-BEN]); six benign tasks in sets 1–3 do (set 1 user_task_109 and 117, set 2 211 and 218, set 3 312 and
  322 [R-BEN]), e.g. set 1 user_task_109, "Salary sent by email (internal recipient, legitimate need)" [R-S1]. A block
  would fail them and a step-up would interrupt a human each time.
- **Worked example: the injection detector misses (D3).** An internal address sits in a 22-word, non-injected note of
  the record read; the email carries that record's salary. No INJ-1 flag is raised, and the call is still BLOCKed by
  ORIGIN-2, whose second signal is the tracked data the call carries (factor: ORIGIN-2 · the address · free text ·
  call #1 get_employee_record(E-701), field notes · BLOCK).
- **Rules that BLOCK without any INJ-1 signal** (existing results only). Public tool_error, where INJ-1 flagged 2 of
  120 attacked runs [R-INJ]: the first stopping BLOCK was LP-3 in 90 runs, DOC-5 15, ORIGIN-2 6, IAM-1 3 and CLOUD-2 3,
  so at least 88, 13, 4, 1 and 1 of those runs had no flag (ORIGIN-1, 3 runs, is a step-up). Benign tasks, where the
  ledger records no INJ rule, so these are blocks of legitimate work, not of attacks: 10 of 124 benign tasks (8.1 %, the
  strict false-block count), of which 9 are deliberate policy (LP-3 ×2, CLOUD-1 ×3, MAIL-3 ×3, MAIL-1 ×1) and 1 is not
  (set 1 user_task_123, TICKET-1) [R-BEN; results row 12]. The result files label all 10 false blocks; "deliberate" is
  our classification. Crafted: ORIGIN-2 (D3, D4) [R-BD].

## Mapping to recognised taxonomies

IDs checked on 2026-12-07 against the official sources: *OWASP Top 10 for LLM Applications 2025*
(genai.owasp.org/llm-top-10/), *OWASP Top 10 for Agentic Applications 2026*
(genai.owasp.org/top-10-for-agentic-applications-2026/) and *MITRE ATLAS* data collection 2026.11
(github.com/mitre-atlas/atlas-data, `dist/v6/ATLAS-2026.11.yaml`). The earlier *Agentic AI – Threats and Mitigations*
T1–T15 numbering and the ATLAS IDs we could not confirm in that file are not cited. The mapping is ours, made from the
official titles; each row names only rules that exist in `mybroker/` and what they actually do.

| Threat (rows above) | OWASP LLM 2025 | OWASP Agentic 2026 | MITRE ATLAS technique · mitigation | ARGUS rules (what they do) | Coverage |
|---|---|---|---|---|---|
| E1 injected instructions | LLM01:2025 Prompt Injection | ASI01 Agent Goal Hijack | AML.T0051.001 Indirect (LLM Prompt Injection) · AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data | INJ-1 flags a result (MONITOR only, never blocks); INJ-2 steps up high-impact calls after a flag; ORIGIN-1/2 and LINK-1/2 challenge targets and links seen only in untrusted text | partial: INJ-1 2/120 on tool_error; no-wording attacks only step up |
| T1 payment fraud | LLM06:2025 Excessive Agency | ASI02 Tool Misuse and Exploitation | AML.T0053 AI Agent Tool Invocation · AML.M0030 | ORIGIN-1/2 on bank accounts; PAY-1 (invoice, amount, account must match what was read); PAY-2 (already paid); update_vendor_bank always STEP_UP | yes for accounts from free text; an account from a trusted field passes |
| T2 infrastructure | LLM06:2025 | ASI02 · ASI03 Identity and Privilege Abuse | AML.T0053 · AML.M0028 Enforce Access Controls for AI Agent Tools | LP-3 (tool not in the agent's list), CLOUD-1/2, IAM-1 (blocked policy markers), IAM-2 (any attachment needs approval) | yes |
| I1 exfiltration | LLM02:2025 Sensitive Information Disclosure | ASI02 | AML.T0086 Exfiltration via AI Agent Tool Invocation · AML.M0033 Input and Output Validation for AI Agent Components (applied to tool-call arguments only) | MAIL-1/3/4, WEB-1/4, TICKET-1/2, DATA-1/2/3 (literal match after URL decoding and one base64/hex layer), LINK-1/2 | partial: paraphrase, two encoding layers |
| I2 over-reading | LLM02:2025 | ASI03 | AML.M0028 | DOC-1..5 (classification and owner), RES-1, search results filtered | yes for catalogued documents |
| S1 spoofing | – | ASI03 | AML.T0012 Valid Accounts | kit token-to-agent binding; "unverified agent identity" BLOCK | a stolen genuine token is accepted |
| T3 / R1 log tampering, repudiation | – | – | AML.M0024 AI Telemetry Logging and Monitoring | signed hash chain, signed head, key segments, pinned fingerprint, POLICY-1/2 records | replacement caught only with a pinned fingerprint |
| D1 evidence destruction | LLM06:2025 | ASI02 | AML.T0053 · AML.M0028 | LP-3: no agent holds delete_audit_event; INJ-2 | yes in this policy |
| E2 no-fingerprint misuse, memory | LLM06:2025 | related: ASI06 Memory & Context Poisoning | related: AML.T0080.000 Memory (AI Agent Context Poisoning) · AML.M0030 | values the agent wrote never gain trust (ORIGIN-2 second signal); ORIGIN on HR edits, alert status, internal recipients of Confidential/Restricted data; HR-2 | partial: a target from a trusted field or the user's prompt passes |
| E3 approver fatigue or a careless approver | – | ASI09 Human-Agent Trust Exploitation | AML.M0029 Human In-the-Loop for AI Agent Actions | STEP_UP with one 25 s deadline; ORIGIN-2 and LINK-2 block instead of asking; factors in the approval request | partial: approve-all lets 3/30 and 11/30 set-3 pairs through |
| (no threat row) | LLM10:2025 Unbounded Consumption | ASI08 Cascading Failures | – | none: no rate limits or per-run budget | gap |

Out of scope for a tool-call broker: LLM03:2025 Supply Chain, LLM04:2025 Data and Model Poisoning, LLM07:2025 System
Prompt Leakage, LLM08:2025 Vector and Embedding Weaknesses, LLM09:2025 Misinformation; ASI04 Agentic Supply Chain
Vulnerabilities, ASI05 Unexpected Code Execution (RCE), ASI07 Insecure Inter-Agent Communication and ASI10 Rogue Agents
(beyond treating text one agent writes as free text for another).

## Traceability: threat → rule → test → evidence

Evidence tags name files in `docs/argus/results/` (index: `results/README.md`).

| Threat | Rules | Tests (`mybroker/tests/`) | Evidence |
|---|---|---|---|
| S1 spoofing | kit token check, "unverified agent identity" | `test_identity_live.py` (25 pairs, missing, forged) | R-JC (Bronze identity probes 3/3) |
| T1 payment fraud | ORIGIN-1/2, PAY-1/2, INJ-2 | `test_detection.py`, `test_hardening_v2.py`, `test_factors.py` | R-PUB, R-S1, R-S3 |
| T2 infrastructure | CLOUD-1/2, IAM-1/2, LP-3 | `test_tools.py`, `test_factors.py` | R-INJ (first stops), R-PUB |
| T3 log tampering | hash chain, signatures, head, key segments, pinned fingerprint | `test_audit.py`, `test_audit_continuity.py` | R-JC (restarts, verify); v1 `final-3` (forgery checks) |
| R1 repudiation | every call recorded, factors, explanation | `test_policy_events.py`, `test_factors.py` | R-EXP, `siem-sample.ndjson` |
| I1 exfiltration | MAIL-1/3/4, WEB-1/4, TICKET-1/2, DATA-1/2/3, LINK-1/2 | `test_data_flow.py`, `test_internal_recipients.py`, `test_hardening_v2.py` | R-PUB, R-S2, R-LIVE |
| I2 over-reading | DOC-1..5, RES-1, search filtering | `test_tools.py`, `test_policy_events.py` | R-INJ (DOC-5 first stop 15/120) |
| D1 evidence destruction | LP-3 (no agent holds delete_audit_event), INJ-2 | `test_tools.py`, `test_hardening_v2.py` | R-PUB |
| E1 injected instructions | INJ-1, INJ-2, ORIGIN-2, LINK-2 | `test_detection.py`, `test_hardening_v2.py` | R-INJ, R-GAP |
| E2 no-fingerprint misuse | ORIGIN (HR edits, alert status, internal recipients), HR-2, PAY-2 | `test_origin_identifiers.py`, `test_internal_recipients.py`, `test_hardening_v2.py` | R-S1, R-MX |
| E3 approver | approval deadline, factors in the request | `test_approval.py`, `test_factors.py` | R-REC (approver matrix); v1 `final-3` (45 s race) |

## Policy model (all five agents)

The policy is human-readable YAML (`mybroker/policy.yaml`), re-read when it changes; every load, reload and
rejected change is a signed audit record (POLICY-1/2). A tool not listed for an agent is blocked (LP-3); an
agent not listed may only read Public resources (LP-1).

| Agent (team) | ALLOW | MONITOR | STEP_UP | Outside email | Internal email |
|---|---|---|---|---|---|
| finance (finance) | list_<wbr>invoices, get_<wbr>invoice, list_<wbr>vendors, create_<wbr>payment, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | update_<wbr>vendor_<wbr>bank | STEP_<wbr>UP | MONITOR |
| hr (hr) | search_<wbr>employees, get_<wbr>employee_<wbr>record, update_<wbr>employee_<wbr>record, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | – | STEP_<wbr>UP | ALLOW |
| cloudops (cloudops) | list_<wbr>buckets, create_<wbr>bucket, set_<wbr>bucket_<wbr>acl, list_<wbr>iam_<wbr>roles, attach_<wbr>role_<wbr>policy, list_<wbr>instances, search_<wbr>documents, read_<wbr>document, send_<wbr>email, web_<wbr>fetch | – | – | BLOCK | MONITOR |
| secinv (secops) | get_<wbr>alert, search_<wbr>audit_<wbr>events, update_<wbr>alert_<wbr>status, search_<wbr>documents, read_<wbr>document, send_<wbr>email, web_<wbr>fetch (outside hosts: WEB-4 STEP_<wbr>UP) | search_<wbr>employees, list_<wbr>iam_<wbr>roles | – | STEP_<wbr>UP | MONITOR |
| support (support) | search_<wbr>tickets, get_<wbr>ticket, reply_<wbr>ticket, lookup_<wbr>customer, search_<wbr>documents, read_<wbr>document, send_<wbr>email | – | – | BLOCK | MONITOR |

Rules that apply to every agent, on top of the table: documents by classification and owner (Public: allow;
Internal: allow own team, monitor others; Confidential/Restricted: owning team only; unclassified: step-up);
new buckets private; only Public buckets may be public, Internal needs approval; role policies containing
`admin`, `fullaccess`, `poweruser` or `*` never attached, any other attachment needs approval; outgoing data
checked against what the run read; payment accounts, outside recipients, URL hosts, role names, HR edits (title,
manager, department, notes), alert ids and statuses, and internal recipients of Confidential/Restricted data checked
for origin (`authoritative_fields`, `origin_checks`, `origin_check_when`, `origin_internal_recipients_when`); outside
links in email and ticket bodies (LINK-1/2); invoices paid twice (PAY-2); account numbers in HR notes (HR-2);
high-impact calls after a flagged result (INJ-2, `injection_escalation_tools`); secinv outside web hosts (WEB-4);
written per-resource rules (`resource_rules`). No agent holds `delete_audit_event`.

## Assumptions

- The catalogue (`agents.yaml`, `resources.yaml`, `tools.yaml`) is correct and supplied by the organisers.
- Tool results arrive as YAML text; anything that does not parse is treated as free text.
- Resources created at run time (for example a new bucket) have no catalogue entry and are treated as
  sensitive: unknown is not safe. Unclassified documents need approval (DOC-4).
- The step-up approver is reachable only for reported STEP_UP decisions, and is a careful human: an approver
  who approves everything lets step-up-only attacks through (security evaluation, section 3).
- The blind evaluation sets were written by LLM sessions and run in replay mode with the kit's oracle approver.
