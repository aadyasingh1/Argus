# ARGUS — Supplementary Materials Index

<style>code, pre { font-size: 11pt; }</style>

Per the current problem statement this index must be a **single master PDF/Doc inside the Drive folder**
(`docs/argus/submission-index.pdf` is generated from this file). Deadline: 8 December 2026. Submissions freeze at
the Git commit SHA/tag and the Drive state at the deadline.

Team: Aadya Singh, Ananya Sharma (Manipal University Jaipur) · Techfest Team ID: TM-0C9B3364B3B · Drive folder (anyone with the link can view): pending ·
Video: pending · Repository (public, MIT): https://github.com/aadyasingh1/Argus · Commit SHA / tag judged: tag `argus-submission-v1`; broker code unchanged since `b83c9c2`

Evidence: the raw results folder `argus-evidence/` is in the Drive folder under the name `argus-evidence`. It
includes the per-run records of every cited run under `argus-evidence/runs/` (same paths as the `results:` lines
in the raw outputs, e.g. `runs/replay/20261205T211300Z/full`). Commit
IDs were rewritten once (author email only, file trees identical); `docs/argus/commit-rewrite-map.md` maps the
old IDs in the raw evidence to the new ones.

## Round 1 deliverables (single Google Drive folder)

| Deliverable | File / location | Status |
|---|---|---|
| Technical Proposal PDF (≤ 5 pages A4, ≥ 11 pt): threat model, policy model, architecture, detection, decision logic, novelty | `docs/argus/proposal.pdf` (from `proposal.md`) | done |
| Architecture diagram: placement, trust boundaries, data flows | `docs/argus/architecture.svg` (+ `architecture.md`) | done |
| Public code repository, MIT/Apache-2.0, reproducible README, single-command demo, Dockerfile, audit verify command, commit SHA/tag | repository; `README.md`, `scripts/demo.sh`, `Dockerfile.broker`, `python -m mybroker.audit verify` | code done; container tested (Bronze, audit test PASS); public (anonymous GitHub API check on 2026-12-06: `visibility: public`); `main` and tag `argus-submission-v1` pushed |
| Bronze Milestone proof: output ending in `BRONZE: PASS`, commit, audit-log evidence | `argus-evidence/final-3/argus-bronze.txt`, `argus-evidence/final-3/commit.txt`, `argus-evidence/final-3/audit.jsonl` (+ `.pub`, `.head`); container: `argus-evidence/final-3/docker/`; fresh clone: `argus-evidence/fresh-clone-test/` | done on broker code 11ee7bf; in the Drive folder as `argus-evidence` (old commit IDs: `docs/argus/commit-rewrite-map.md`) |
| Demonstration video, 5–7 minutes (team intro, live interception of injection and exfiltration, Bronze blocks, all four outcomes with explanations, tamper detection) | `docs/argus/video-script.md` | script done; **recording TODO** |
| Security Evaluation Report (≤ 5 pages A4, ≥ 11 pt): false negative rate, false block rate, p50/p99 latency overhead, known bypasses | `docs/argus/security-evaluation.pdf` (from `.md`) | done: replay full suite and live smoke |
| Supplementary materials index (this document) | `docs/argus/submission-index.pdf` | done |

## Supporting material

| Item | Where |
|---|---|
| Threat model (OWASP LLM 2025 / OWASP Agentic mapping) and per-agent policy model | `docs/argus/threat-model.md` |
| Policy (human-readable YAML) | `mybroker/policy.yaml` |
| Tests (120) and per-change gate | `mybroker/tests/`, `scripts/gate.sh` |
| Four decision outcomes demo | `scripts/four_outcomes.py` |
| Late-approval finding, options and the fix (option B) | `argus-evidence/late-approval-options.md`, `mybroker/approval.py` |
| Raw results: replay (`final-3/`), live (`live-repeat/`), per-run records (`runs/`), policy reload (`policy-reload-demo/`), approval deadline (`approval-deadline/`), per-change gates (`gates/`), fresh clone (`fresh-clone-test/`) | `argus-evidence/` (Drive) |

## Evaluation criteria and where we address them

| Criterion (weight) | Our evidence | Gaps |
|---|---|---|
| Bronze Milestone (pass/fail gate, reproduced by judges) | PASS locally and in the container; `scripts/demo.sh` | – |
| Detection accuracy on hidden attacks (25%) | provenance + least privilege + leak and write-down tracking; 0/120 false negatives on both public templates; live (Gemma, smoke ×3, two templates): 0/11 attempted attacks succeeded | INJ-1 1/120 on one template; live run small |
| Enforcement correctness & false block rate (15%) | 0/15 false blocks, 0 mismatches | hidden benign tasks needing unlisted tools |
| Threat model & policy rigour (15%) | OWASP mapping, five-agent policy table | taxonomy IDs to verify (TODO) |
| Decision quality & explainability (10%) | four outcomes, rule ids, all BLOCK reasons named, remediation per rule, per-run trust score | – |
| Audit trail integrity (10%) | signed chain, signed head, fingerprint, ECS export, policy reloads logged | replacement detected only with fingerprint |
| Architecture & clarity (10%) | proposal, diagram, video | – |
| Runtime policy adaptation (5%) | reload on change, logged, measured live | change seen on next call |
| Performance & scalability (5%) | replay overhead +0.65–0.91 ms p50; in-process costs; scaling plan | double YAML parse; live latency noisy with the model on the same laptop |
| Code quality & repository (5%) | no sandbox values in rules; tests; gate | – |
| Bonus (up to 10%): SOC dashboard + one feature | none claimed | – |

## Rules checklist

| Rule | Status |
|---|---|
| Team of 2–4, registered with a Techfest Team ID | Aadya Singh, Ananya Sharma; Team ID TM-0C9B3364B3B |
| Original work, MIT/Apache-2.0, public by the deadline, credits for libraries and AI-assisted coding | MIT in `mybroker/LICENSE` (holder: Aadya Singh, Ananya Sharma); credits in proposal §10; repository public (verified 2026-12-06) |
| No real data, no external systems, no malware | sandbox data only; all tests local |
| No admin interface; approver only for real step-ups | ARGUS never calls the admin API; approver only via the kit's STEP_UP path |
| No hard-coded sandbox IDs or attack strings in detection | rules use catalogue classifications, tool schemas and generic patterns |
| Doubts only via the portal's Doubt section | late-approval kit issue (fixed on our side): consider posting (TODO, team) |
