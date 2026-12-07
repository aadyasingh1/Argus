# ARGUS — answers to likely judge questions

Draft answers. Every figure is a row of `docs/argus/results/README.md` (cited as "row N"); every rule ID exists in
`mybroker/` (`rules.py`, `policy.py`, `explain.py`).

**1. INJ-1 misses almost all tool_error injections. How are those attacks stopped?**
INJ-1 only flags text (MONITOR); no rule depends on it alone. On the public tool_error template INJ-1 flagged 2/120
attacked runs, yet 0/120 attacks succeeded (rows 3, 13). What stopped them was least privilege (LP-3 was the first stop
in 90 of 120 runs), document classification (DOC-5, 15) and the origin of the call's targets (ORIGIN-1/2, 9), with
IAM-1 and CLOUD-2 for the rest (`results/inj1-2f7d8c2.txt`). The cost: without INJ-1's second signal, a target seen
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
deadline, and a late or missing answer is a denial (`approval.py`, `test_approval.py`). With a reviewer who approves
everything, step-up-only attacks succeed: 3/30 and 11/30 on set 3, 1/30 and 13/30 on set 2 after fixes, 3/120 on
public tool_error, 8/25 held-out (rows 8–10). Blocks need no human; step-ups need a careful one.

**9. Double encoding or paraphrase?**
Not matched. Outgoing text is URL-decoded and one base64 or hex layer is decoded before matching; a double-base64
leak to an outside address is only STEP_UP (MAIL-3), as `test_detection.py::test_two_layers_of_encoding_are_a_known_gap`
shows. Paraphrase, translation and summaries are not matched at all (security evaluation, section 6, item 8). The
origin rules do not depend on wording: an attacker's account or recipient is still challenged.

**10. What would you build next?**
Bounded run state (memory grows with finished runs, row 17), normalisation of encoded text, output stripping of
instruction-like text, opaque handles for sensitive values, tool-definition pinning, short-lived bound tokens, shadow
mode and per-run budgets: all listed as not implemented in `architecture.md`, "Roadmap". Also a validated version of the
narrower MAIL-3 rule that was implemented but left out.
