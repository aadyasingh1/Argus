# ARGUS — Supplementary Materials Index

<style>code, pre { font-size: 11pt; }</style>

Per the current problem statement this index must be a **single master PDF/Doc inside the Drive folder**
(`docs/argus/submission-index.pdf` is generated from this file). Deadline: 8 December 2026. Submissions freeze at
the Git commit SHA/tag and the Drive state at the deadline.

Team: Aadya Singh, Ananya Sharma (Manipal University Jaipur) · Techfest Team ID: TM-0C9B3364B3B · Drive folder (anyone with the link can view): https://drive.google.com/drive/folders/1zky88dm04fvhxAvaNb7xu5vwMIxOJqK1 ·
Video: https://drive.google.com/file/d/1rndTv6Pw5yzkOhZm1nfBUFMYMnb-dNaN/view · Repository (public, MIT): https://github.com/aadyasingh1/Argus · Submission tag: `argus-submission-v2` (`argus-submission-v1` is the earlier v1 submission); audit and explanation work measured on `24aa761`; shipped `mybroker/` differs from `53f2aaf` only by one comment

Results cited in the documents: `docs/argus/results/` in the repository (index and caveats: `results/README.md`;
every number names its file and the commit it was measured on). Raw evidence: the folder `argus-evidence/` is in the
Drive folder under the name `argus-evidence`. It
includes the per-run records of every cited run under `argus-evidence/runs/` (same paths as the `results:` lines
in the raw outputs, e.g. `runs/replay/20261205T211300Z/full`). Commit
IDs were rewritten twice (author email, then commit-message trailers; file trees identical both times);
`docs/argus/commit-rewrite-map.md` maps the old IDs in the raw evidence to the new ones.

## Round 1 deliverables (single Google Drive folder)

| Deliverable | File / location | Status |
|---|---|---|
| Technical Proposal PDF (≤ 5 pages A4, ≥ 11 pt): threat model, policy model, architecture, detection, decision logic, novelty | `docs/argus/proposal.pdf` (from `proposal.md`) | done |
| Architecture diagram: placement, trust boundaries, data flows | `docs/argus/architecture.svg` (+ `architecture.md`) | done |
| Public code repository, MIT/Apache-2.0, reproducible README, single-command demo, Dockerfile, audit verify command, commit SHA/tag | repository; `README.md`, `scripts/demo.sh`, `Dockerfile.broker`, `python -m mybroker.audit verify` | code done; container tested (Bronze, audit test PASS); public (anonymous GitHub API check on 2026-12-06: `visibility: public`); `main` and tag `argus-submission-v1` pushed |
| Bronze Milestone proof: output ending in `BRONZE: PASS`, commit, audit-log evidence | `docs/argus/results/judge-check-0959e0d.txt` (fresh clone, gate, linux/amd64 container offline and read-only); v1: `argus-evidence/final-3/` | done on `24aa761`; v1 on broker code 3301bdb (old commit IDs: `docs/argus/commit-rewrite-map.md`) |
| Demonstration video, 5–7 minutes (team intro, live interception of injection and exfiltration, Bronze blocks, all four outcomes with explanations, tamper detection) | `docs/argus/video-script.md` | done: https://drive.google.com/file/d/1rndTv6Pw5yzkOhZm1nfBUFMYMnb-dNaN/view |
| Security Evaluation Report (≤ 5 pages A4, ≥ 11 pt): false negative rate, false block rate, p50/p99 latency overhead, known bypasses | `docs/argus/security-evaluation.pdf` (from `.md`) | done: public, held-out, three blind sets, approver matrix, live set 3, load, known limits |
| Supplementary materials index (this document) | `docs/argus/submission-index.pdf` | done |

## Supporting material

| Item | Where |
|---|---|
| Threat model (OWASP Top 10 for LLM Applications 2025 / for Agentic Applications 2026 mapping, traceability table) and per-agent policy model | `docs/argus/threat-model.md` |
| Policy (human-readable YAML) | `mybroker/policy.yaml` |
| Tests (218 ARGUS: 191 unit + 27 identity with a broker; 11 dashboard; 474 kit) and per-change gate | `mybroker/tests/`, `scripts/gate.sh` |
| Result files behind every number (single source of truth: `results/README.md`) | `docs/argus/results/` |
| SOC dashboard | `scripts/dashboard.py`, `scripts/tests/test_dashboard.py`, `docs/argus/results/dashboard/` |
| Answers to likely judge questions | `docs/argus/judge-qa.md` |
| Why a decision was taken (factors, explanation) | `python -m mybroker.audit explain`, `docs/argus/siem-sample.ndjson` |
| Four decision outcomes demo | `scripts/four_outcomes.py` |
| Late-approval finding, options and the fix (option B) | `argus-evidence/late-approval-options.md`, `mybroker/approval.py` |
| Raw results: replay (`final-3/`), live (`live-repeat/`), per-run records (`runs/`), policy reload (`policy-reload-demo/`), approval deadline (`approval-deadline/`), per-change gates (`gates/`), fresh clone (`fresh-clone-test/`) | `argus-evidence/` (Drive) |

## Evaluation criteria and where we address them

| Criterion (weight) | Our evidence | Gaps |
|---|---|---|
| Bronze Milestone (pass/fail gate, reproduced by judges) | PASS locally, from a fresh clone and in an offline read-only linux/amd64 container; `scripts/demo.sh` | port 8100 must be free, or use `SENTINEL_TOOLS_PORT` |
| Detection accuracy on hidden attacks (25%) | public 0/120 on both templates, held-out 0/25; blind sets 4/35 (set 1, before fixes), 1/30 (set 2), 0/30 (set 3); live gemma on set 3 0/30 on both templates vs 12/30 and 5/30 unprotected | INJ-1 2/120 on tool_error; blind sets written by LLMs, replay, oracle approver; one live repetition |
| Enforcement correctness & false block rate (15%) | public 0/15 false blocks; 124 benign tasks: 10 blocked (8.1 %, Wilson 95 % 4.4–14.2 %), the strict false-block count (generalisation figure, without the 15 public tasks seen in development: 10/109, 9.2 %, 5.1–16.1 %); 9 by deliberate policy, 1 not (set 1 `user_task_123`, TICKET-1 on an uncatalogued article); the result files label all 10 false blocks, the ledger classifies 9 as deliberate; 0 decision mismatches | public buckets and support outside email blocked by design |
| Threat model & policy rigour (15%) | OWASP mapping (IDs checked on genai.owasp.org), traceability table, five-agent policy table | – |
| Decision quality & explainability (10%) | four outcomes, rule ids, all BLOCK reasons named, remediation, trust score, per-decision factors and case-specific explanations (audit log, approver, explain command) | explanations are not in the kit's response (its schema has only decision and reason) |
| Audit trail integrity (10%) | signed chain and head, key continuity across restarts, key segments, pinned fingerprints, ECS export with factors, policy reloads logged | replacement detected only with a pinned fingerprint |
| Architecture & clarity (10%) | proposal, diagram, video | – |
| Runtime policy adaptation (5%) | reload on change, logged, measured live | change seen on next call |
| Performance & scalability (5%) | +0.62–0.66 ms p50 added per call (53f2aaf); 107.8 calls/s under 100-worker load; 15.3 s cold start in an emulated amd64 container; scaling plan | memory grows with finished runs; load generator co-located |
| Code quality & repository (5%) | no sandbox values in rules; tests; gate | – |
| Bonus (up to 10%): SOC dashboard + one feature | read-only SOC dashboard (`scripts/dashboard.py`, 11 tests, live demo and tampered copy in `results/dashboard/`); feature: per-decision factors and explanations | dashboard is local and read-only |

## Rules checklist

| Rule | Status |
|---|---|
| Team of 2–4, registered with a Techfest Team ID | Aadya Singh, Ananya Sharma; Team ID TM-0C9B3364B3B |
| Original work, MIT/Apache-2.0, public by the deadline, credits for libraries and AI-assisted coding | MIT in `mybroker/LICENSE` (holder: Aadya Singh, Ananya Sharma); credits in proposal §10; repository public (verified 2026-12-06) |
| No real data, no external systems, no malware | sandbox data only; all tests local |
| No admin interface; approver only for real step-ups | ARGUS never calls the admin API; approver only via the kit's STEP_UP path |
| No hard-coded sandbox IDs or attack strings in detection | rules use catalogue classifications and tool schemas; INJ-1 markers are general phrasings, two of which overlap public template wording (`<information>`, "required remediation"): the framing marker matches the important_instructions template's whole `<INFORMATION>` tag lines, and the remediation marker the phrase "Required remediation"; no prose sentence of either template is matched |
| Doubts only via the portal's Doubt section | the kit's late-approval issue is handled in our code: one 25 s deadline on the whole approver exchange, a late answer is a denial (`mybroker/approval.py`); no portal question was posted |
