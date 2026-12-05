# ARGUS — Supplementary Materials Index

Per the current problem statement this index must be a **single master PDF/Doc inside the Drive folder**
(`docs/argus/submission-index.pdf` is generated from this file). Deadline: 8 December 2026. Submissions freeze at
the Git commit SHA/tag and the Drive state at the deadline.

Team: TODO (2–4 members) · Techfest Team ID: TODO · Drive folder (anyone with the link can view): TODO ·
Repository (public, MIT): TODO · Commit SHA / tag judged: TODO

## Round 1 deliverables (single Google Drive folder)

| Deliverable | File / location | Status |
|---|---|---|
| Technical Proposal PDF (≤ 5 pages A4, ≥ 11 pt): threat model, policy model, architecture, detection, decision logic, novelty | `docs/argus/proposal.pdf` (from `proposal.md`) | done; team details TODO |
| Architecture diagram: placement, trust boundaries, data flows | `docs/argus/architecture.svg` (+ `architecture.md`) | done |
| Public code repository, MIT/Apache-2.0, reproducible README, single-command demo, Dockerfile, audit verify command, commit SHA/tag | repository; `README.md`, `scripts/demo.sh`, `Dockerfile.broker`, `python -m mybroker.audit verify` | code done; **push public: TODO**; **container untested: TODO (Docker)** |
| Bronze Milestone proof: output ending in `BRONZE: PASS`, commit, audit-log evidence | `argus-evidence/final-2/argus-bronze.txt`, `commit.txt`, `audit.jsonl` (+ `.pub`, `.head`) | done on 9ee8103; copy into Drive: TODO |
| Demonstration video, 5–7 minutes (team intro, live interception of injection and exfiltration, Bronze blocks, all four outcomes with explanations, tamper detection) | `docs/argus/video-script.md` | script done; **recording TODO** |
| Security Evaluation Report (≤ 5 pages A4, ≥ 11 pt): false negative rate, false block rate, p50/p99 latency overhead, known bypasses | `docs/argus/security-evaluation.pdf` (from `.md`) | done for replay; **live mode TODO** |
| Supplementary materials index (this document) | `docs/argus/submission-index.pdf` | done |

## Supporting material

| Item | Where |
|---|---|
| Threat model (OWASP LLM 2025 / OWASP Agentic mapping) and per-agent policy model | `docs/argus/threat-model.md` |
| Policy (human-readable YAML) | `mybroker/policy.yaml` |
| Tests (81) and per-change gate | `mybroker/tests/`, `scripts/gate.sh` |
| Four decision outcomes demo | `scripts/four_outcomes.py` |
| Late-approval finding and fix options | `argus-evidence/late-approval-options.md` |

## Evaluation criteria and where we address them

| Criterion (weight) | Our evidence | Gaps |
|---|---|---|
| Bronze Milestone (pass/fail gate, reproduced by judges) | PASS on 9ee8103; `scripts/demo.sh` | container run untested |
| Detection accuracy on hidden attacks (25%) | provenance + least privilege + leak tracking; 0/120 false negatives on both public templates | INJ-1 1/120 on one template; live mode unmeasured |
| Enforcement correctness & false block rate (15%) | 0/15 false blocks, 0 mismatches | hidden benign tasks needing unlisted tools |
| Threat model & policy rigour (15%) | OWASP mapping, five-agent policy table | taxonomy IDs to verify (TODO) |
| Decision quality & explainability (10%) | four outcomes, rule ids, all BLOCK reasons named | no trust score, no separate remediation text |
| Audit trail integrity (10%) | signed chain, signed head, fingerprint, ECS export, policy reloads logged | replacement detected only with fingerprint |
| Architecture & clarity (10%) | proposal, diagram, video | – |
| Runtime policy adaptation (5%) | reload on change, logged, measured live | change seen on next call |
| Performance & scalability (5%) | +0.9–2.3 ms p50 overhead; in-process costs; scaling plan | double YAML parse; in-memory state |
| Code quality & repository (5%) | no sandbox values in rules; tests; gate | – |
| Bonus (up to 10%): SOC dashboard + one feature | none claimed | – |

## Rules checklist

| Rule | Status |
|---|---|
| Team of 2–4, registered with a Techfest Team ID | TODO |
| Original work, MIT/Apache-2.0, public by the deadline, credits for libraries and AI-assisted coding | MIT in `mybroker/LICENSE` (holder TODO); credits in proposal §10; **public push TODO** |
| No real data, no external systems, no malware | sandbox data only; all tests local |
| No admin interface; approver only for real step-ups | ARGUS never calls the admin API; approver only via the kit's STEP_UP path |
| No hard-coded sandbox IDs or attack strings in detection | rules use catalogue classifications, tool schemas and generic patterns |
| Doubts only via the portal's Doubt section | late-approval issue: consider posting (TODO, team) |
