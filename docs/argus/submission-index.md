# ARGUS submission index (Round 1)

| Deliverable (problem statement, Round 1) | Where | Status |
|---|---|---|
| Threat model | `docs/argus/threat-model.md` | draft complete; team review TODO |
| Architecture (with diagram) | `docs/argus/architecture.md` (Mermaid diagram) | draft complete; export the diagram to PNG/PDF for the Drive folder: TODO |
| Technical proposal (≤ 5 pages) | `docs/argus/proposal.md` | draft complete; team names, repository URL, commit: TODO |
| Bronze Milestone: repository passing `sentinel check --suite bronze` | this repository, `mybroker/` | PASS on commit `6f1991d` (replay); commit to name on the portal: TODO |
| Bronze command output ending in `BRONZE: PASS` + commit | `argus-evidence/final/argus-bronze.txt`, `argus-evidence/final/commit.txt` | done (local evidence folder, not in the repo) |
| Blocks shown in the audit log | `argus-evidence/final/audit.jsonl`, `scripts/demo.sh` step 4 | done |
| README that lets judges reproduce Bronze | `README.md` (`scripts/demo.sh`) | done; tested with `SENTINEL_TOOLS_PORT=8110` |
| Demonstration video (3–5 min) | `docs/argus/video-script.md` | script done; recording TODO |
| Google Drive folder link ("anyone with the link can view") | – | TODO |
| Repository access for organisers (private allowed in Round 1) | – | TODO: create remote, push, grant access (not done: pushing needs approval) |
| Open-source licence (MIT or Apache 2.0) | `mybroker/LICENSE` (MIT); kit `LICENSE` and `NOTICE` kept | done; copyright holder names TODO |

Supporting material:

| Item | Where |
|---|---|
| Security evaluation report (≤ 5 pages) | `docs/argus/security-evaluation.md` |
| Tests | `mybroker/tests/` (`uv run pytest mybroker/tests`) |
| Per-change gate | `scripts/gate.sh` |
| Progress log, Q&A preparation | `argus-evidence/progress.md`, `qa-questions.md`, `qa-answers.md` |

Open items before submission (8 December 2026):

1. Docker: install Docker, build `Dockerfile.broker`, run Bronze and the audit test against the container.
2. Decide on the late-approval fix (needs a kit change or a runtime replacement of a kit function).
3. Fill team details, licence copyright holder, repository URL; push; record the commit SHA on the portal.
4. Record the video.
