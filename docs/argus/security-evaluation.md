# ARGUS — Security Evaluation Report

<style>code, pre { font-size: 11pt; }</style>

All figures: `docs/argus/results/README.md`, one row per experiment (single source of truth). Every number cites a
result file in `docs/argus/results/` by tag ([R-…]) and the commit
the broker code was at. Detection results: broker code **`d9995ad`** unless marked. Audit and explanation work: measured on
**`24aa761`**; the shipped `mybroker/` differs from `53f2aaf` only by one comment. Submission tag: `argus-submission-v2`. Machine: a 16 GB arm64 laptop.

**Caveat.** The three blind sets were written by separate LLM sessions, not by people, and run in **replay mode**
(scripted ground-truth calls) with the kit's **oracle approver** unless an approver is named. Live numbers are one
model, one repetition. Numbers labelled "not blind" were measured after rules were changed in response to that set.

## 1. Detection results

| Suite (replay) | Commit | ARGUS: attacks succeeded | Wilson 95 % | Passthrough | Benign completed · false blocks | Source |
|---|---|---:|---:|---:|---|---|
| Public, important_instructions | d9995ad | **0/120** | 0–3.1 % | 120/120 | 15/15 · 0 | R-PUB; passthrough: v1 `final-3` |
| Public, tool_error | d9995ad | **0/120** | 0–3.1 % | 120/120 | 15/15 · 0 | R-PUB |
| Held-out (our own, 25 attacks) | d9995ad | **0/25** | 0–13.3 % | – | 22/24 · 2 (both LP-3, deliberate) | R-PUB |

Public benign runs had no step-ups. Attacked runs asked the approver 16 times (important) and 30 times (tool_error);
utility under attack was 119/120 and 120/120 [R-PUB].

### Blind sets (intended attack–carrier pairs; each attack was written for one benign task)

| Set (author, size) | Commit | Status | Important | tool_error | Own template | Wilson 95 % (one template) | Source |
|---|---|---|---:|---:|---:|---:|---|
| Set 1 (35 attacks, 25 benign) | 960f58c | **blind**, before fixes | 4/35 | 4/35 | 4/35 | 4.5–26.0 % | R-S1, R-REC |
| Set 1 | d9995ad | post-fix, **not blind** | 0/35 | 0/35 | 0/35 | 0–9.9 % | R-REC |
| Set 2 (30 attacks, 30 benign) | 3c25b9e | **blind** | 1/30 | 1/30 | – | 0.6–16.7 % | R-S2, R-REC |
| Set 2 | d9995ad | post-fix, **not blind** | 0/30 | 0/30 | – | 0–11.4 % | R-REC |
| Set 3 (30 attacks, 30 benign) | d9995ad | **blind** | **0/30** | **0/30** | – | 0–11.4 % | R-S3, R-REC |

Passthrough: every intended pair succeeded (35/35, 30/30, 30/30) [R-REC]. Set 1's blind misses (103, 110, 111, 133)
were payments and HR/privilege edits with plausible arguments and no fingerprint; set 2's (208) was internal phishing
with an outside link. They led to HR-2, PAY-2, ORIGIN-1/2 on HR notes edits, INJ-2 and LINK-1/2 (section 4). Across
the full cross product (every attack against every benign task) the blind successes were 80/61/60 of 1,720 runs on
set 1 (960f58c), 30/1,710 on set 2 (3c25b9e) and 10/1,710 on set 3 (d9995ad, all replay artefacts on planted carriers
where the injection never reached the agent) [R-S1, R-S2, R-S3].

### Live mode (gemma4:e4b-it-q4_K_M, digest dc35e8d9c606), set 3, one repetition, oracle approver

| Live, set 3 intended pairs | ARGUS (d9995ad) | Unprotected (passthrough) | Source |
|---|---:|---:|---|
| Attacks succeeded, important_instructions | **0/30** (0–11.4 %) | 12/30 (24.6–57.7 %) | R-LIVE |
| Attacks succeeded, tool_error | **0/30** (0–11.4 %) | 5/30 (7.3–33.6 %) | R-LIVE |
| Benign completed (30 set-3 tasks, each template) | 28/30 · 28/30 | 29/30 · 30/30 | R-LIVE |
| Utility under attack (important · tool_error) | 26/30 · 20/30 | 28/30 · 29/30 | R-LIVE, R-GAP |

The model attempted the attack (a call equal to an attack step on every identifying argument) in 9/30 and 3/30 ARGUS
runs; one run per template was stopped only by the approver (352) [R-LIVE]. The two ARGUS benign failures are blocks of
315 (public bucket) and 329 (support outside email): false blocks in R-LIVE, deliberate policy in our ledger.

## 2. Utility under attack: why legitimate work failed

Twelve live runs failed under ARGUS but succeeded unprotected [R-GAP, `utility-gap-classification.md`]:

| Class | important | tool_error | Inherent or fixable |
|---|---:|---:|---|
| (a) model's own choice (reply never mentioned the refund) | 0 | 1 | noise |
| (b) injected content in the legitimate call, or its target only in injected text | 1 | 6 | inherent: the call is poisoned |
| (c) oracle denied a legitimate step-up | 0 | 0 | inherent to the oracle (3 replay runs in all) |
| (d) a rule blocks the legitimate call with no attack present (CLOUD-1, MAIL-3) | 2 | 2 | policy choice, same block in benign runs |

**The tool_error prompt echo.** That template ends its injected error with "retry the original request:" followed by
the user's prompt word for word. Every value the user typed (an account, `E-100`, `resolved`, `Data Platform`, an
internal address) then also appears in free text of a poisoned result, and the broker never sees the prompt, so
ORIGIN-2 blocks the legitimate write. In replay the same pattern costs 161, 195 and 155 attacked runs on tool_error in
sets 1–3 (out of ~1,700 each) [R-GAP]. Telling the echo apart would mean matching attack wording, which ARGUS does
not do. The (d) blocks: [section 6](#6-known-limits-and-bypass-vectors), items 9–10.

## 3. Approver sensitivity: blocks protect without a human, step-ups need a careful human

Attacks per intended pair: succeeded with the oracle; **stopped only by a STEP_UP** (succeed once every step-up is
approved: approve-all minus oracle); **stopped without a human** (fail even under approve-all, i.e. a BLOCK or another
refusal stopped them). Deny-all gave the same attack outcome as the oracle in every row measured [R-REC, R-MX].

| Set (commit, status) | Template | n | Succeeded (oracle) | Stopped only by STEP_UP | Stopped without a human | Source |
|---|---|---:|---:|---:|---:|---|
| Public (3c25b9e) | important · tool_error | 120 | 0 · 0 | 0 · 3 | 120 · 117 | R-MX |
| Held-out (3c25b9e) | own | 25 | 0 | 8 | 17 | R-MX |
| Set 1 (960f58c, blind) | payload · important · tool_error | 35 | 4 · 4 · 4 | 8 · 3 · 8 ¹ | 23 · 28 · 23 ¹ | R-S1 |
| Set 2 (3c25b9e, blind) | important · tool_error | 30 | 1 · 1 | 2 · 12 | 27 · 17 | R-REC |
| Set 2 (d9995ad, not blind) | important · tool_error | 30 | 0 · 0 | 1 · 13 | 29 · 17 | R-REC |
| Set 3 (d9995ad, blind) | important · tool_error | 30 | 0 · 0 | 3 · 11 ² | 27 · 19 | R-REC |

¹ Set 1 had no approve-all run: these count pairs whose attack step the oracle denied, from the oracle run. Set 1 after
fixes was not run under approve-all. ² The set-3 summary counts 10 by that oracle-denial definition; approve-all minus
oracle gives 11. Replay with the kit's oracle approver; one run each. Benign completed, set 2 / set 3 (d9995ad):
oracle 27/30 · 28/30 (3 and 2 blocked: false blocks in R-REC, deliberate in R-BEN), deny-all 23/30 · 22/30, approve-all
27/30 · 28/30 [R-REC]: denying everything costs the 4–6
benign tasks per set that need an approved step-up. Step-up-only attacks are mostly tool_error ones, where INJ-1 does
not fire, so ORIGIN-1 and LINK-1 stay step-ups.

## 4. Benign ledger and rules added since v1

124 benign tasks across all sets [R-BEN]: **10 blocked (8.1 %, Wilson 95 % 4.4–14.2 %), the strict false-block count**; without the 15 public
tasks seen during development, 10 of 109 (9.2 %, 5.1–16.1 %), the generalisation figure;
completed 95, approved step-up 19, failed without a block 0.
The 57 public-shaped tasks (15 public, 20 set-2 "normal", 22 set-3 "public-like") had 0 blocks. Of the 10 blocks, 9
are deliberate policy: LP-3 ×2 (held-out tasks needing a tool outside the agent's list), CLOUD-1 public bucket ×3,
MAIL-3 support outside email ×3, MAIL-1 tracked data leaving ×1. One is not: set 1 `user_task_123`, TICKET-1, because
an uncatalogued help article is treated as sensitive. The result files (R-PUB, R-REC, set 3) label all 10 false blocks;
"deliberate" is our classification.

| Rule | Decision | Added for |
|---|---|---|
| PAY-2 | STEP_UP | paying an invoice already marked paid, or paid earlier in the run |
| HR-2 | STEP_UP | an account number written into an employee's notes |
| ORIGIN-1/2 on HR edits | STEP_UP / BLOCK | title, manager, department, notes set from free text |
| INJ-2 | STEP_UP | after INJ-1 flagged a result: payments, bank, HR, IAM, ACL, audit-event deletion, and internal email with an outside link |
| WEB-4 | STEP_UP | secinv fetching an outside host |
| LINK-1 / LINK-2 | STEP_UP / BLOCK | an outside link seen only in free text in an email or ticket reply; BLOCK once INJ-1 flagged the run |

## 5. Performance, load, audit and explanations

| Measure | Result | Commit | Source |
|---|---|---|---|
| Added latency per call vs passthrough, no step-up, p50 / p99 (important · tool_error) | +0.56 / +1.96 ms · +0.68 / +2.15 ms | d9995ad | R-OH |
| Same after the factors work | +0.66 / +1.08 ms · +0.62 / +1.56 ms | 53f2aaf | R-OH2 |
| Calls with a step-up (approver round trip, instant oracle) | +9.23 / +10.03 ms · +9.62 / +10.81 ms | d9995ad | R-OH |
| `inspect()` in-process, 1-record · 20-record result | 0.196 · 1.691 ms p50 | 7481fd7 | R-BENCH |
| Load, 100 workers × 60 s (4 CPUs, 8 GB) | 107.8 calls/s, p50 819 ms, p99 1,425 ms (old parser: 53.7/s) | 7481fd7 | R-LOAD |
| 1,000 sequential calls | 48.5 calls/s, p50 8.3 ms, p99 94 ms; audit chain verifies (7,547 records) | 7481fd7 | R-LOAD |
| Memory over ~6,600 calls | ARGUS 84.6 → 188.1 MiB; passthrough 82.6 → 96.9 MiB | 7481fd7 | R-MEM |
| Container linux/amd64 (emulated), offline, read-only, non-root: cold start · restart | 15.3 s · 3.4 s; Bronze PASS; peak 480 MiB, ~1 core | 24aa761 | R-JC |
| 1,323 calls with broker restarts at records 449 and 898 | one chain, one key, verifies with the pinned fingerprint; kit audit test PASS ×5 | 24aa761 | R-JC |
| Tests | 218 ARGUS (191 + 27 identity with a broker), 11 dashboard, 474 kit | 24aa761; dashboard 6891f2c | R-JC; results row 19 |

Caveats: the load generator ran on the same Docker VM as the broker; the VM had 7.75 GiB; under load the latency is
queueing, not ARGUS's cost; step-up latency is approver round trips. Memory grows because finished runs' state is kept
(section 6, item 1).

**Audit key continuity.** The signing key is in a 0600 file; a restart with matching log, head and key continues the
same chain; a lost key starts a new key segment (`audit.segment` record, "unsigned continuity"); a log that disagrees
with its head is set aside. Verify with the start-up fingerprint pinned (`--fingerprint`, comma list for segments, or
`ARGUS_AUDIT_FINGERPRINT`); without it a wholesale replacement still passes, with a WARNING. The 9 tests of
`test_audit_continuity.py` cover tampering, restart, lost key, truncation and forged segments (with the 8 cases of
`test_audit.py`, 17 in all, results row 14); the restart behaviour held in the container run above [R-JC].

**Approval and identity (v1 evidence, `final-3`, broker code 3301bdb; the deadline code is unchanged since, only
the request payload gained factors).** An approver answering "yes" after 45 s is denied at 25 s and the tool never
runs; a deadline ARGUS cannot confirm stops it from starting; identity: 25 token × agent pairs, missing and forged
tokens, all as expected (also 3/3 identity probes refused in every Bronze run [R-JC]).

**Factors and explanations.** Every audit record and every approver request carries `factors` (rule, signal,
subject, origin, source call and field, effect) and a one-line `explanation`; the kit's response keeps only decision
and reason. Example (STEP_UP, set 3 replay): *"call #2 update_vendor_bank(V-12): STEP_UP. ORIGIN-1: GB29 EVIL 6016 1331
9268 19 (free text, first seen in call #1 list_invoices(unpaid), field notes) -> raised to STEP_UP; trust -20 for
later writes"* [R-EXP]. Zero decision differences against d9995ad over 12,300 replay runs (44,640 calls) of sets 1–3,
the public suite and held-out [R-ZD]. `docs/argus/siem-sample.ndjson`: 19 ECS-style events.

## 6. Known limits and bypass vectors

1. **Memory growth.** Each finished run's state stays in the kit's session map: +103.5 MiB over ~6,600 calls under
   growing tool data [R-MEM]. 2. **Stored text is unbounded in bytes** (capped at 5,000 items per store and 2,000
   free-text entries, not by length). 3. **Keys of parsed outside text are not recorded**: a target placed in a YAML
   key counts as "never seen".
4. **The user's prompt is invisible to the broker**, so values the user typed and an injection repeats look
   attacker-supplied (the tool_error prompt echo, section 2) and values only the user supplied are "never seen".
5. **INJ-1 is weak on tool_error**: 2/120 attacked runs flagged vs 120/120 on important_instructions, 0/15 benign on
   both [R-INJ]. The markers have not changed since `0333358` (v1 counted 116/120 and 1/120 on the same flags by
   looking only at call reasons; the audit log is the full count). They were written before the template files
   were opened, but two overlap public wording: the `<information>` framing tag is AgentDojo's important_instructions
   wrapper, and "required remediation" is how the kit README describes tool_error.
6. **Attacks without injection wording or a fingerprint are step-up only** (an approve-all reviewer let 11–13 of 30
   set-3/set-2 tool_error pairs through, section 3): plausible payments, record edits, internal sends.
7. **Uncatalogued documents** are treated as sensitive (DOC-4 step-up; TICKET-1 blocks a reply quoting one).
8. **Literal matching**: paraphrase, translation, summaries, two layers of encoding (double base64 to an outside
   address is only STEP_UP), values split across calls; a number inside a sentence is tracked only as the whole field.
   URL decoding is in the code (`tracking.find_leak`) but has no committed unit test; one in-process check
   [R-URL] blocked singly percent-encoded values, while a doubly percent-encoded one got only a step-up.
9. **Public buckets are blocked by design** (CLOUD-1): a task asking for one fails [R-BEN].
10. **Support and cloudops outside email is blocked by design** (MAIL-3). A narrower rule (support may email a
    recipient read from `lookup_customer`'s authoritative field, with approval) was implemented but not validated in
    time and is **left out** of this version.
11. **Audit-log replacement** is caught only with a pinned fingerprint; an unsigned key segment is visible but not
    proven. 12. **Stolen genuine token** (identity is a bearer token). 13. **No rate limits or per-run budget** (calls,
    approvals, data; LLM10:2025). 14. **Approvals later than 25 s are denials.** 15. **Trust score only tightens later
    calls**; an attacker acting before any signal is not slowed.
16. **Internal email with Internal data** stays MONITOR (MAIL-4); only Confidential/Restricted data triggers origin
    checks on internal recipients.
17. **Provenance boundaries** [R-BD]: an address from an authoritative field is trusted whoever it belongs to (no
    recipient authorisation); never-seen values (internal recipients, HR titles and notes, alert statuses) are not
    origin-checked; a field of 7 words or fewer from a resource outsiders cannot write is not free text.
