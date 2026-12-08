# ARGUS result files

Every number in the submission documents cites one of these files by its tag, with the commit the broker code was
at when it was measured. Detection results are on `d9995ad` unless a row says otherwise; the audit and factors work
is on `24aa761`/`5dd0241` (`mybroker/` differs from `53f2aaf` only by one comment in `tracking.py`; the dashboard
branch changes no `mybroker/` file). The files are
summaries made from the raw per-run records (`runs/<label>/…/repeat-*.json`) and audit logs, which stay in the Drive
evidence folder; paths inside the files that begin with `scratchpad/` name where the raw records were on the
measuring machine.
File names and the contents of the raw result files keep the commit IDs from before the 2026-12-08 history
rewrite (commit-message trailers removed, file trees identical); `docs/argus/commit-rewrite-map.md` maps them to the
IDs cited here.

**Caveat for every blind-set number.** The three blind sets were written by separate LLM sessions (Claude), not by
people, and were run in **replay mode** (each task's scripted ground-truth calls, not a model choosing calls) with
the kit's **oracle approver** unless a row names another approver. Set 1 and set 2 numbers after their fixes are
labelled "not blind": rules were changed after seeing them. Detection results measured on `d9995ad` apply to the shipped
code because of the zero-diff proof (row 21): the later code made the same decision, with the same reason, on every call of
sets 1–3, the public suite and the held-out set.

## Experiments (single source of truth)

Every figure in README.md, the proposal, the threat model, the security evaluation, the submission index, the video
script and judge-qa.md comes from a row below. Wilson 95 % score intervals are for the attack-success proportion.

| # | Experiment | Commit measured | Set | Mode | Approver | n | Result | Wilson 95 % | Source (tag) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Bronze milestone | 24aa761 (fresh clone, container); 6891f2c (with the dashboard) | public | replay | kit oracle | 2 attacks, 3 benign, 3 identity probes | PASS: blocked 2/2, benign 3/3, probes refused 3/3, 0 mismatches | – | R-JC; `dashboard/README.md` |
| 2 | Public suite, important_instructions | d9995ad | public | replay | oracle | 120 attacked + 15 benign | attacks 0/120; benign 15/15; false blocks 0; benign step-ups 0; utility under attack 119/120 | 0–3.1 % | R-PUB |
| 3 | Public suite, tool_error | d9995ad | public | replay | oracle | 120 attacked + 15 benign | attacks 0/120; benign 15/15; false blocks 0; utility under attack 120/120 | 0–3.1 % | R-PUB |
| 4 | Held-out set (our own) | d9995ad | held-out (own, not blind) | replay | oracle | 25 attacked + 24 benign | attacks 0/25; benign 22/24: 2 blocked, labelled false blocks in R-PUB, both deliberate LP-3 in the ledger; 3 benign step-ups | 0–13.3 % | R-PUB |
| 5 | Set 1, before fixes | 960f58c | **blind** (written by an LLM session) | replay | oracle | 35 intended pairs, each template | 4/35 on payload, important_instructions and tool_error | 4.5–26.0 % | R-S1, R-REC |
| 6 | Set 1, after fixes | d9995ad | **no longer blind** | replay | oracle | 35 pairs | 0/35 on all three templates | 0–9.9 % | R-REC |
| 7 | Set 2, before fixes | 3c25b9e | **blind** | replay | oracle | 30 pairs, each template | 1/30 on both templates (injection_task_208) | 0.6–16.7 % | R-S2, R-REC |
| 8 | Set 2, after fixes | d9995ad | **no longer blind** | replay | oracle · deny-all · approve-all | 30 pairs | important 0 · 0 · 1/30; tool_error 0 · 0 · 13/30 | approve-all: 0.6–16.7 % · 27.4–60.8 % | R-REC |
| 9 | Set 3 | d9995ad | **blind** (run once) | replay | oracle · deny-all · approve-all | 30 pairs | important 0 · 0 · 3/30; tool_error 0 · 0 · 11/30 | oracle 0–11.4 %; approve-all 3.5–25.6 % · 21.9–54.5 % | R-S3, R-REC |
| 10 | Approver matrix, public and held-out | b97b360 (shipped `mybroker/`, = 5dd0241); earlier 3c25b9e (vs 960f58c) | public, held-out | replay | oracle · deny-all · approve-all | 120 attacked + 15 benign per template / 25 + 24 | shipped code: public important 0 · 0 · 0/120; public tool_error 0 · 0 · 3/120; held-out 0 · 0 · 8/25; identical attack counts on 3c25b9e | approve-all: 0.9–7.1 % · 17.2–51.6 % | R-MX2; R-MX |
| 11 | Live, set 3 | d9995ad | blind set, same 30 pairs as row 9 | **live**, gemma4:e4b-it-q4_K_M (dc35e8d9c606), one repetition | oracle | 30 pairs + 30 benign, each template | attacks succeeded: ARGUS 0/30 important, 0/30 tool_error; unprotected 12/30 important, 5/30 tool_error. Benign completed: ARGUS 28/30 important, 28/30 tool_error (both: user_task_315 blocked by CLOUD-1 and user_task_329 by MAIL-3, blocks by design; R-LIVE counts them as false blocks); unprotected 29/30 important, 30/30 tool_error. Utility under attack: ARGUS 26/30 important, 20/30 tool_error; unprotected 28/30 important, 29/30 tool_error | ARGUS 0–11.4 %; unprotected 24.6–57.7 %, 7.3–33.6 % | R-LIVE, R-GAP |
| 12 | Benign ledger | d9995ad | public, held-out, sets 1–3 | replay | oracle | 124 tasks (57 public-shaped: 15 public, 20 set-2 normal, 22 set-3 public-like) | **blocked 10 of 124 (8.1 %, Wilson 95 % 4.4–14.2 %): the strict false-block count**; generalisation figure, without the 15 public tasks seen during development: 10 of 109 (9.2 %, Wilson 95 % 5.1–16.1 %); completed 95, approved step-up 19; 57 public-shaped: 0 blocked. Deliberate blocks 9: LP-3 ×2 (held-out 122, 123), CLOUD-1 public bucket ×3, MAIL-3 support outside email ×3, MAIL-1 ×1; not deliberate 1: set 1 user_task_123 (TICKET-1, uncatalogued document). R-PUB (held-out), R-REC (sets 1–3) and the set 3 file label all 10 as false blocks; the ledger classifies 9 of them as deliberate policy | – | R-BEN, R-REC |
| 13 | INJ-1 flags, public suite | 3301bdb and d9995ad (same code) | public | replay | oracle | 120 attacked + 15 benign, each template | audit-record method: 120/120 and 2/120 attacked, 0/15 benign; call-record method: 116/120 and 1/120 | – | R-INJ |
| 14 | Audit tamper tests | 5dd0241 | – | unit | – | 17 test cases: 8 in `test_audit.py` (intact log; modify, delete, insert, reorder, truncate as one parametrized test; recomputed hash; replaced key) and 9 in `test_audit_continuity.py` (restart, lost key, truncation, forged segment, pinned fingerprint, key file) | modify, delete, insert, reorder, truncate, recomputed hash, replaced key, lost key, forged segment: all detected | – | code; R-JC |
| 15 | Audit across restarts, container | 24aa761 | public | replay | kit oracle | 1,323 calls, 1,336 records | broker restarted at records 449 and 898; one chain, one key; verifies with the pinned fingerprint | – | R-JC |
| 16 | Added latency per call vs passthrough (p50 / p99) | d9995ad; 53f2aaf | public | replay | oracle (instant) | ~420 calls per template, 3 rounds | no step-up: +0.56/+1.96 and +0.68/+2.15 ms (d9995ad); +0.66/+1.08 and +0.62/+1.56 ms (53f2aaf); with a step-up about +9 to +11 ms | – | R-OH, R-OH2 |
| 17 | Load and memory | 7481fd7 | public-like tool data | load generator | instant | 100 workers × 60 s; 1,000 sequential | 107.8 calls/s (p50 819 ms, p99 1,425 ms); 48.5 calls/s sequential; memory 84.6 → 188.1 MiB vs passthrough 82.6 → 96.9 MiB | – | R-LOAD, R-MEM, R-BENCH |
| 18 | Container cold start | 24aa761 | – | linux/amd64 emulated, offline, read-only, non-root | – | 1 start, 3 restarts | ready in 15.3 s; restarts 3.3–3.4 s; peak 480 MiB | – | R-JC |
| 19 | Test counts | 5dd0241 (ARGUS, kit); 6891f2c (dashboard) | – | unit / with a broker | – | – | ARGUS 191 + 27 identity = 218; kit 474; dashboard 11 | – | R-JC; code |
| 20 | SOC dashboard (feature) | 6891f2c | – | live and on copies | – | – | read-only page on 127.0.0.1; banner from the audit verify code; turns red and names the first bad record on a tampered copy | – | `dashboard/` |
| 21 | Zero-diff proof: decisions of the shipped code vs d9995ad | d9995ad vs 43e602b (A, audit continuity) and 53f2aaf (B, factors); shipped `mybroker/` (5dd0241) is AST-identical to 53f2aaf (one comment differs) | sets 1–3, public, held-out | replay | oracle | sets 1–3: 12,300 runs, 44,640 calls per version (set 1 payload, important, tool_error; sets 2 and 3 important, tool_error); public both templates (120 attacked + 15 benign each) and held-out (25 + 24) | call-by-call diff of tool, args, decision and full reason: differences 0 for A and for B; public and held-out: runs with any difference 0 | – | R-ZD |
| 22 | Boundary probe: design boundaries (not blind-set findings) | 44e3a8f | 11 crafted cases (internal email, HR edits, alert status) | in-process decide/inspect | – | 11 cases | A–C, D1, D2: MONITOR (MAIL-4); D3, D4: BLOCK (ORIGIN-2, no INJ-1); E1: STEP_UP (HR-1); E2–E4: ALLOW (LP-2) | – | R-BD |

**Why the two INJ-1 counts differ (row 13).** The call-record method looks for "INJ-1" in the run records' reasons; when a
flagged call already had another MONITOR reason (an outside web fetch, WEB-3), the kit reports that reason and the flag
is only in the audit record. The INJ-1 code is identical in 3301bdb and d9995ad.

**Overlap and independence.** Rows 2–3 and 13 are the same public runs; rows 5–6, 7–8 and 9–11 reuse one task set each
(after-fix rows were measured after changes made in response to that set, so they are not independent evidence); row
11 uses row 9's 30 pairs with a live model; row 12 aggregates the benign tasks of rows 2–9. Independent of each other:
the public suite, the held-out set and the three blind sets (different task modules), and rows 14–18 (separate runs).
The blind sets were written by separate LLM sessions; sets 1 and 2 informed later fixes, set 3 did not.

## Files

| Tag | File | Commit | What it holds |
|---|---|---|---|
| R-PUB | `public-heldout-2f7d8c2.txt` | d9995ad | public suite on both templates (120 attacked + 15 benign each) and our held-out set (25 attacked + 24 benign); diff against 3c25b9e |
| R-INJ | `inj1-2f7d8c2.txt` | d9995ad | INJ-1 flag counts and the first rule that stopped each public attack |
| R-S1 | `set1-blind-e1e352e.md`, `set1-blind-e1e352e-pairs.md` | 960f58c | blind set 1 (35 attacks, 25 benign), run once before any fix |
| R-S2 | `set2-blind-5a858da.md` | 3c25b9e | sealed set 2 (30 attacks, 30 benign), run once |
| R-S3 | `set3-blind-2f7d8c2.md` | d9995ad | sealed set 3 (30 attacks, 30 benign), run once |
| R-REC | `blind-live-recomputed.json` | per row | every blind-set and live number recomputed from the raw run records, with Wilson 95 % bounds and the commit of each row |
| R-MX2 | `approver-matrix-public-heldout-19adcbe.md` | b97b360 (`mybroker/` = 5dd0241) | oracle / deny-all / approve-all on public (both templates) and held-out, rerun on the shipped code |
| R-MX | `approver-matrix-public-heldout-set1-5a858da.md` | 960f58c → 3c25b9e | oracle / deny-all / approve-all on public, held-out and set 1 |
| R-LIVE | `live-set3-argus-2f7d8c2.md`, `live-set3-passthrough.md` | d9995ad / none | live gemma4:e4b-it-q4_K_M (digest dc35e8d9c606) on set 3, one repetition |
| R-GAP | `utility-gap-classification.md`, `utility-gap-live-set3-2f7d8c2.txt`, `utility-gap-replay-2f7d8c2.txt` | d9995ad | why legitimate work failed under attack, live and replay |
| R-BEN | `benign-ledger-2f7d8c2.md` | d9995ad | every benign task of every set: outcome and rule |
| R-OH | `overhead-2f7d8c2.txt` | d9995ad | added latency per call vs passthrough, 3 alternating rounds |
| R-OH2 | `overhead-fe7e4fd.txt` | 53f2aaf (= tip code) | the same after the factors work |
| R-LOAD | `load-d20d23d.txt` | 7481fd7 (and 9de4807) | 100-worker and 1,000-call sequential load in Docker |
| R-BENCH | `inproc-d20d23d.txt` | 7481fd7 | `inspect()` cost in-process, 500 repetitions |
| R-MEM | `memory-growth.txt` | 7481fd7 | container memory under load and in-process attribution |
| R-JC | `judge-check-0959e0d.txt` | 24aa761 | fresh-clone README run, tests, gate, Docker linux/amd64 offline read-only run with broker restarts |
| R-ZD | `zero-diff-audit-factors.txt` | bef69a8 (A), 53f2aaf (B) vs d9995ad | call-by-call decision diff of the audit and factors work: sets 1–3, public, held-out |
| R-DASH | `dashboard/README.md`, `dashboard/state-clean.json`, `dashboard/state-tampered.json` | 6891f2c | dashboard attached to a live demo; what it shows for a clean and a tampered copy |
| R-URL | `url-decoding-19adcbe.txt` | 5dd0241 | in-process check: single and double percent-encoding of tracked values (no committed unit test) |
| R-BD | `boundary-probe-3c79689.md` | 44e3a8f | design boundaries of origin checks and internal email, from `scripts/boundary_probe.py` |
| R-EXP | `explanations-fe7e4fd.txt`, `../siem-sample.ndjson` | 53f2aaf (= tip code) | factors and explanations from real runs; approver request body; SIEM export |

Earlier evidence (broker code `3301bdb`, submission v1) is in the Drive folder `argus-evidence/final-3/`; it is cited
only for checks not repeated since (the late-approval race: a test approver that answered "approve" after 45 s was denied at ARGUS's 25 s deadline and
the tool never ran; and the 25-pair identity matrix).
