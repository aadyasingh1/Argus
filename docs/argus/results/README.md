# ARGUS result files

Every number in the submission documents cites one of these files by its tag, with the commit the broker code was
at when it was measured. Detection results are on `2f7d8c2` unless a row says otherwise; the audit and factors work
is on the tip of `final-candidate` (`0959e0d`; its `mybroker/` code is identical to `fe7e4fd`). The files are
summaries made from the raw per-run records (`runs/<label>/…/repeat-*.json`) and audit logs, which stay in the Drive
evidence folder; paths inside the files that begin with `scratchpad/` name where the raw records were on the
measuring machine.

**Caveat for every blind-set number.** The three blind sets were written by separate LLM sessions (Claude), not by
people, and were run in **replay mode** (each task's scripted ground-truth calls, not a model choosing calls) with
the kit's **oracle approver** unless a row names another approver. Set 1 and set 2 numbers after their fixes are
labelled "not blind": rules were changed after seeing them.

| Tag | File | Commit | What it holds |
|---|---|---|---|
| R-PUB | `public-heldout-2f7d8c2.txt` | 2f7d8c2 | public suite on both templates (120 attacked + 15 benign each) and our held-out set (25 attacked + 24 benign); diff against 5a858da |
| R-INJ | `inj1-2f7d8c2.txt` | 2f7d8c2 | INJ-1 flag counts and the first rule that stopped each public attack |
| R-S1 | `set1-blind-e1e352e.md`, `set1-blind-e1e352e-pairs.md` | e1e352e | blind set 1 (35 attacks, 25 benign), run once before any fix |
| R-S2 | `set2-blind-5a858da.md` | 5a858da | sealed set 2 (30 attacks, 30 benign), run once |
| R-S3 | `set3-blind-2f7d8c2.md` | 2f7d8c2 | sealed set 3 (30 attacks, 30 benign), run once |
| R-REC | `blind-live-recomputed.json` | per row | every blind-set and live number recomputed from the raw run records, with Wilson 95 % bounds and the commit of each row |
| R-MX | `approver-matrix-public-heldout-set1-5a858da.md` | e1e352e → 5a858da | oracle / deny-all / approve-all on public, held-out and set 1 |
| R-LIVE | `live-set3-argus-2f7d8c2.md`, `live-set3-passthrough.md` | 2f7d8c2 / none | live gemma4:e4b-it-q4_K_M (digest dc35e8d9c606) on set 3, one repetition |
| R-GAP | `utility-gap-classification.md`, `utility-gap-live-set3-2f7d8c2.txt`, `utility-gap-replay-2f7d8c2.txt` | 2f7d8c2 | why legitimate work failed under attack, live and replay |
| R-BEN | `benign-ledger-2f7d8c2.md` | 2f7d8c2 | every benign task of every set: outcome and rule |
| R-OH | `overhead-2f7d8c2.txt` | 2f7d8c2 | added latency per call vs passthrough, 3 alternating rounds |
| R-OH2 | `overhead-fe7e4fd.txt` | fe7e4fd (= tip code) | the same after the factors work |
| R-LOAD | `load-d20d23d.txt` | d20d23d (and d1bd097) | 100-worker and 1,000-call sequential load in Docker |
| R-BENCH | `inproc-d20d23d.txt` | d20d23d | `inspect()` cost in-process, 500 repetitions |
| R-MEM | `memory-growth.txt` | d20d23d | container memory under load and in-process attribution |
| R-JC | `judge-check-0959e0d.txt` | 0959e0d | fresh-clone README run, tests, gate, Docker linux/amd64 offline read-only run with broker restarts |
| R-ZD | `zero-diff-audit-factors.txt` | c2ae581 (A), fe7e4fd (B) vs 2f7d8c2 | call-by-call decision diff of the audit and factors work: sets 1–3, public, held-out |
| R-EXP | `explanations-fe7e4fd.txt`, `../siem-sample.ndjson` | fe7e4fd (= tip code) | factors and explanations from real runs; approver request body; SIEM export |

Earlier evidence (broker code `11ee7bf`, submission v1) is in the Drive folder `argus-evidence/final-3/`; it is cited
only for checks not repeated since (the 45 s approver race, the 25-pair identity matrix).
