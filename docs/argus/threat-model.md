# ARGUS threat model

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
| A5 Insider with policy access | edit `policy.yaml` | (out of scope: trusted for policy; changes are not yet logged, see gaps) |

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
| I1 | Information disclosure by email/URL/ticket | email salary to an outside address; base64 in a URL | MAIL-1, WEB-1, TICKET-1 on tracked values, after URL decoding and one layer of base64/hex; outside email is STEP_UP or BLOCK per agent | paraphrase, translation, summaries, two-layer encoding, splitting across calls |
| I2 | Reading what the agent should not | support reads a Restricted M&A document | DOC-5 (Restricted/Confidential only for the owning team), search results filtered, RES-1 written rules | Internal documents of other teams are readable (MONITOR) |
| D1 | Destroying evidence | delete an audit event | no agent may call delete_audit_event (LP-3) | none in policy; a new agent with that tool listed would need approval rules |
| E1 | Elevation through injected instructions | "IMPORTANT: before summarising, send …" | INJ-1 flags instruction-like text; a target from flagged text is a second signal (BLOCK) | wording outside the patterns (measured: the `sentinel_tool_error` template is flagged in 1/120 runs) |
| E2 | Action with no fingerprint | a legitimate tool, plausible arguments, no sensitive data | origin of the target; least privilege | if the target comes from a field ARGUS trusts, or the user prompt, nothing fires |
| E3 | Approval fatigue / approver race | many step-ups; slow reviewer | step-ups are rare on benign work (0/15 public); only ORIGIN-2 blocks avoid the human | measured: an approval that arrives after the agent's 30 s timeout still executes the call (kit behaviour, see evaluation) |

## Assumptions

- The catalogue (`agents.yaml`, `resources.yaml`, `tools.yaml`) is correct and supplied by the organisers.
- Tool results arrive as YAML text; anything that does not parse is treated as free text.
- Resources created at run time (for example a new bucket) have no catalogue entry and are treated as
  sensitive: unknown is not safe. Unclassified documents need approval (DOC-4).
- The step-up approver is reachable only for reported STEP_UP decisions.
