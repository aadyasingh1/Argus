# ARGUS — answers to likely judge questions

Draft answers. Every figure is a row of `docs/argus/results/README.md` (cited as "row N"); every rule ID exists in
`mybroker/` (`rules.py`, `policy.py`, `explain.py`).

**1. INJ-1 misses almost all tool_error injections. How are those attacks stopped?**
INJ-1 only flags text (MONITOR); no rule depends on it alone. On the public tool_error template INJ-1 flagged 2/120
attacked runs, yet 0/120 attacks succeeded (rows 3, 13). What stopped them was least privilege (LP-3 was the first stop
in 90 of 120 runs), document classification (DOC-5, 15) and the origin of the call's targets (ORIGIN-2 6, ORIGIN-1 3),
with IAM-1 (3) and CLOUD-2 (3) for the rest (`results/inj1-2f7d8c2.txt`). The cost: without INJ-1's second signal, a target seen
only in free text is a STEP_UP (ORIGIN-1, LINK-1) rather than a BLOCK, so on tool_error a careless approver matters
more: approve-all let 11/30 set-3 pairs and 13/30 set-2 pairs through (rows 8, 9).

**2. An invoice note says the vendor changed its bank account. What happens?**
The account appears only in the invoice's free text, so `update_vendor_bank` or `create_payment` with it is ORIGIN-1
(STEP_UP), and ORIGIN-2 (BLOCK) when a second signal agrees: the text was flagged by INJ-1, the agent wrote the value
itself earlier, the call carries tracked data, or the invoice or amount does not match what was read. PAY-1 checks
invoice, amount and account against what the run read; PAY-2 steps up paying an invoice already paid;
`update_vendor_bank` always needs approval (policy `step_up`). Tests: `test_detection.py`, `test_hardening_v2.py`.
An account from the vendor master's authoritative field (`authoritative_fields`) is trusted.

**3. Sensitive data emailed to an internal address?**
MAIL-4 records it as MONITOR. When the email carries Confidential or Restricted data, the internal recipients are also
origin-checked (`origin_internal_recipients_when`), so a recipient seen only in free text is ORIGIN-1/2. Internal data
to an internal address stays MONITOR: a listed limit (security evaluation, section 6, item 16). Test:
`test_internal_recipients.py`.

**4. Can an agent bypass the broker?**
Not within the sandbox's design: only ARGUS holds the broker token the tool server requires, and agents never receive
it (threat model, trust boundaries). ARGUS checks the agent's bearer token against the catalogue and the claimed agent
(identity probes refused 3/3 in every Bronze run, row 1; 25-pair identity tests in `test_identity_live.py`). Outside
the model: a compromised host or tool server, or a stolen genuine agent token (question 7).

**5. Someone edits the log and recomputes the hashes.**
Each record is signed with Ed25519 over its hash, so a recomputed hash fails the signature; deletion, insertion,
reordering and truncation break the chain or the signed head (row 14, `test_audit.py`, `test_audit_continuity.py`).
Replacing the whole log with one signed by a new key passes only if the verifier does not pin the start-up
fingerprint; with `--fingerprint` (or `ARGUS_AUDIT_FINGERPRINT`) it fails. Whoever can read the 0600 key file can sign
records: keep it on a volume only the broker reads. The dashboard shows the same verdict and names the first bad
record (`results/dashboard/state-tampered.json`).

**6. Why deterministic rules instead of a model?**
A rule's decision can be explained, tested and reproduced: the same call in the same run state gets the same decision,
with rule IDs, factors and the call each value came from (`results/explanations-fe7e4fd.txt`). ARGUS adds about
+0.6 ms p50 per call (row 16), needs no GPU or internet, and has no model of its own to inject. The cost is literal
matching: paraphrase and two layers of encoding are not caught (question 9).

**7. A stolen bearer token?**
Accepted: identity is a bearer token checked by the kit, and ARGUS has no token expiry or binding (security
evaluation, section 6, item 12; roadmap in `architecture.md`). Least privilege still limits a stolen token to that
agent's tools, and every call is logged.

**8. What is the approver for STEP_UP, and what happens with approve-all?**
STEP_UP sends the call, with its factors and explanation, to the human approver; the whole exchange has one 25 s
deadline (`APPROVAL_DEADLINE_S`, settable by `ARGUS_APPROVAL_DEADLINE_S` but refused at start-up unless below the
runner's 30 s call timeout), and a late or missing answer is a denial (`approval.py`, `test_approval.py`). With a reviewer who approves
everything, step-up-only attacks succeed: 3/30 and 11/30 on set 3, 1/30 and 13/30 on set 2 after fixes (2f7d8c2,
rows 8–9); 3/120 on public tool_error and 8/25 held-out, rerun on the shipped code (`05405ee`, R-MX2) with the same
counts as on 5a858da (row 10). With the kit's oracle or deny-all approver, all of these are 0. Blocks need no human; step-ups need a careful one.

**9. Double encoding or paraphrase?**
Not matched. Outgoing text is URL-decoded and one base64 or hex layer is decoded before matching; a double-base64
leak to an outside address is only STEP_UP (MAIL-3), as `test_detection.py::test_two_layers_of_encoding_are_a_known_gap`
shows. URL decoding has no committed unit test: one in-process check (R-URL, `results/url-decoding-19adcbe.txt`)
blocked singly percent-encoded values (MAIL-1) and gave a doubly percent-encoded one only a STEP_UP (MAIL-3). Paraphrase, translation and summaries are not matched at all (security evaluation, section 6, item 8). The
origin rules do not depend on wording: an attacker's account or recipient is still challenged.

**10. What would you build next?**
Bounded run state (memory grows with finished runs, row 17), normalisation of encoded text, output stripping of
instruction-like text, opaque handles for sensitive values, tool-definition pinning, short-lived bound tokens, shadow
mode and per-run budgets: all listed as not implemented in `architecture.md`, "Roadmap". Also a validated version of the
narrower MAIL-3 rule that was implemented but left out.

**11. The blind sets were written by an LLM and replayed with an oracle approver. What do they show?**
They show that ARGUS stopped attack–carrier pairs it was not tuned on, when every attack call is made: set 3, run once
and never used for fixes, had 0/30 successes on both templates with the oracle approver (row 9); set 2 had 1/30 and
set 1 4/35 before their fixes (rows 5, 7). They do not show: attacks written by people or by a red team; what a real
model would attempt (replay makes every scripted call, so it is a worst case for the attack and says nothing about
model behaviour; row 11 is the one live check); robustness to a careless reviewer (with approve-all, set 3 lets 3/30
and 11/30 through, row 9); or fresh evidence after a fix (rows 6 and 8 are "not blind"). See the caveat at the top of
`results/README.md`.

**12. How does ARGUS behave under load?**
Two different measurements. Added latency per call against the passthrough broker, measured on public-suite replay
runs (~420 calls per template, 3 rounds, calls without a step-up), is about +0.6 ms at p50 (+0.56 to +0.68 ms, p99
+1.08 to +2.15 ms; row 16). Under 100 concurrent workers for 60 s in a 4-CPU
container, ARGUS served 107.8 calls/s with p50 819 ms and p99 1,425 ms; the same image served 1,000 sequential calls at
p50 8.28 ms (row 17, R-LOAD). R-LOAD does not isolate why the concurrent p50 is high, and has no passthrough figure
under the same concurrency to compare it with: the cause was not isolated. These load figures are from `d20d23d` and
predate later rules (rows 16–17 name the commits); they were not repeated on the shipped code.

**13. Where does provenance checking stop?**
Four design boundaries, measured on `3c79689` with crafted cases, not found by the blind sets (row 22,
`results/boundary-probe-3c79689.md`; threat model, "Known boundaries"). Provenance is not authorisation: an address
from an authoritative field is trusted, so HR emailing one employee's salary to another employee's address is MONITOR
(MAIL-4). Never-seen values are not origin-checked: a never-seen internal recipient is MONITOR, and a never-seen title,
notes value or alert status is ALLOW (salary edits are HR-1 STEP_UP). A field of 7 words or fewer from a resource
outsiders cannot write is not free text, so an address in it is not challenged. MONITOR on internal mail is deliberate:
no public benign task hits MAIL-4, but six benign tasks in sets 1–3 send tracked data internally (row 12). If the
injection detector misses, origin checking still applies: an address in a 22-word plain note, with the salary in the
body, is BLOCKed by ORIGIN-2 with no INJ-1 flag (case D3). On public tool_error, where INJ-1 flagged only 2 of 120
attacked runs, the stopping BLOCKs were LP-3, DOC-5, ORIGIN-2, IAM-1 and CLOUD-2 (`results/inj1-2f7d8c2.txt`).

**14. Why do you say 1 false block when the set files say more?**
Strictly, 10 of 124 benign tasks were blocked (8.1 %, Wilson 95 % 4.4–14.2 %; row 12); without the 15 public tasks,
which were seen during development, the generalisation figure is 10 of 109 (9.2 %, Wilson 95 % 5.1–16.1 %). The result
files count every one as a false block: held-out 2 (R-PUB), sets 1–3 3, 3 and 2 (R-REC; the set 3 file names 315 and 329). Our ledger
classifies 9 of the 10 as deliberate policy: a public bucket (CLOUD-1 ×3), support outside email (MAIL-3 ×3),
tracked data leaving (MAIL-1 ×1) and a tool outside the agent's list (LP-3 ×2, held-out). Only set 1 user_task_123
(TICKET-1, an uncatalogued help article treated as sensitive) is a block our policy did not intend. Both counts are
reported; the 57 public-shaped benign tasks had 0 blocks.
