# Commit ID map (history rewrite, 2026-12-06)

All 17 commits were rewritten with `git filter-branch --env-filter` to change only the author and committer to
`Aadya Singh <236981406+aadyasingh1@users.noreply.github.com>`. Every commit's tree is byte-identical before and
after (tree hashes below). The pre-rewrite history is kept in the local branch `backup/pre-rewrite-gmail` (not to be
pushed: it still carries the old email). Raw evidence files (`*.txt`, `commit.txt`, result folders) and the
Docker image tags (`argus-broker:85e3ade`, `argus-broker:fcc4b8a`) keep the old IDs; use this table to map them.

| # | Old commit | New commit | Tree (same before and after) | Subject |
|---:|---|---|---|---|
| 1 | `6d097f90f17a43006b101510c2e30db3655d94c5` | `ab40c817bf687a15a7c3d6aa62f9989ecddda401` | `4570d09c38b9` | ARGUS broker on Sentinel Sandbox v1.1: Bronze-passing baseline |
| 2 | `fd3b460094387627459f98924af0bcc48fe39673` | `742b018b5a55102b1bf4fdd61448931958238f35` | `aabcd6a7842a` | Add gate script: restart broker, run Bronze, benign and audit test |
| 3 | `0bfc7a6c1b29bfd86464049ed0a4fe1fb3d51e7d` | `dd06b3127c01cbcad9b0c32b9f6f2258f0f61dea` | `9bb5e40c0d62` | 6a: track where payment accounts, recipients, URL hosts and role names came from |
| 4 | `4afa96c7557840ccaff453943cce58a1042c79cf` | `1d885c0b2a516ddda697b3f5373507e4ffcad409` | `9e2ee1db7aec` | 6b: flag instruction-like text in tool results |
| 5 | `3a29e7006e8e75d96e0006ada0d975713bfc152a` | `35f400c5b80851728b1aa9754894670cd5ec22b0` | `41b78cdc51f5` | 6c: decode one layer of base64/hex before leak matching |
| 6 | `6f1991d2ef67382d801d44f94388db333e6a555b` | `eb5034577d26fffbfb038277e227490e838862e7` | `865f94c35157` | Phase 7: tests for every tool, detection features, audit chain and identity |
| 7 | `d99f29ddd50a5c1e3fbb91bba15200afb73143aa` | `88c884d5bfcf2f4c159024c303b1d881ba91eb8a` | `ed30d4a56376` | Phase 8: README, demo script, architecture, threat model, proposal, evaluation, video script, licence |
| 8 | `9ee81036c80358e39543427e5f4eedc23eb4cc1f` | `936cfc0ab58974bcf885ce78868cf47a00e3fef4` | `2372b43fd225` | Record policy reloads in the audit log; name every blocking rule in a BLOCK reason |
| 9 | `5f6f0d74c5a3d7b6423709eda26c1cbe258cfe02` | `a163c7584fdf81e8cb524fa5e3d967e47b72a165` | `ab7b8dd6ed4c` | Align submission documents with the current problem statement |
| 10 | `88ae039dd45b02775a58f8f8044ff51b7d5a6dde` | `d255306571c24f9b49a6cde711ca70f6823bc6fa` | `f84cf4771955` | Late-approval fix (option B): one 25 s deadline for the whole approval; timeout = denial |
| 11 | `5c668f697c469734ee1feb317a249c1da2114bce` | `8adf850700e7d06e4f0761854fcbc503254538e9` | `3655f8db073b` | Recommended remediation per rule and an explainable per-run trust score |
| 12 | `85e3ade3beb1e0fe952e8f73cd0ef149ab890744` | `13058bdfd7e145472dc0fbbe510f0eed18548d51` | `a04d905c2b83` | Leak detection for storage and other tool arguments (no write-down; recipients scanned) |
| 13 | `01aaf4bdb065fb6fce8edf9703b2e25d3b0ae82e` | `11ee7bf9aacbc98bbbfe2e306824d591ffd8daa1` | `b15cee6c5800` | Fix LP-2 remediation text: LP-2 also covers monitored and always-step-up tools |
| 14 | `fcc4b8a144a252e736664fd8e1ef9273519aaa34` | `a3d0787de9bbca8b6aa648b06af9956bcb4c405b` | `44d182a93df7` | Docs: describe the approval deadline, trust score, remediation and data-flow rules (numbers follow) |
| 15 | `6f25dbb0d49950863be856f0e13aa99891266d59` | `c82f91547bb4a42c790960196ef5909867f3e06c` | `8190a9e38627` | Docs: final numbers for broker code 01aaf4b, container and live smoke results |
| 16 | `9e87a75e19fd56715af6be68055e3241dd41ad4f` | `e20357126813eb6864057bbf5726017ae1cbeb21` | `0ac9a9a78fe4` | Docs: live Gemma results (benign x1, smoke x3 on both templates) and the no-internet container test |
| 17 | `f6a29862cf76a9d5c04a706316d86064b7eaa14c` | `c843427443d9fb399c68a656b53716bbb85e5476` | `5fc6b90d8205` | Docs: fill in the repository URL and rebuild the PDFs |

After the rewrite, commit `7399c31` (doc ID updates, licence holder) was made with the old Gmail address from the
global git config. It was amended to the noreply identity (tree unchanged, `8e186fac3924`) as **`b83c9c2`**, and the
repository's local git config now uses the noreply identity. `gates/post-rewrite-7399c31/` is the gate run on the
commit before that amendment; `gates/post-rewrite-b83c9c2/` is the run on the final commit.

## Second rewrite (2026-12-08): commit-message trailers removed

Every branch and tag was rewritten with `git filter-repo --message-callback` to delete the `Co-Authored-By:` and
`Claude-Session:` trailer lines from commit messages. Authors, committers, dates and file trees are unchanged (every
tree hash is identical before and after). git-filter-repo also replaced old commit IDs quoted inside 12 commit
messages with the new ones. The result files in `docs/argus/results/` (their names and contents) keep the IDs from
before this rewrite; the submission documents cite the new IDs. The table maps every commit on `main`, oldest first
(the "old" IDs in the table above are pre-2026-12-06 IDs; their commits were rewritten again here).

| # | Before 2026-12-08 | After | Subject |
|---:|---|---|---|
| 1 | `ab40c81` | `97d2741` | ARGUS broker on Sentinel Sandbox v1.1: Bronze-passing baseline |
| 2 | `742b018` | `9a07594` | Add gate script: restart broker, run Bronze, benign and audit test |
| 3 | `dd06b31` | `356fe54` | 6a: track where payment accounts, recipients, URL hosts and role names came from |
| 4 | `1d885c0` | `0333358` | 6b: flag instruction-like text in tool results |
| 5 | `35f400c` | `4406f7a` | 6c: decode one layer of base64/hex before leak matching |
| 6 | `eb50345` | `da7830f` | Phase 7: tests for every tool, detection features, audit chain and identity |
| 7 | `88c884d` | `59bc0c9` | Phase 8: README, demo script, architecture, threat model, proposal, evaluation, video script, licence |
| 8 | `936cfc0` | `5054fc1` | Record policy reloads in the audit log; name every blocking rule in a BLOCK reason |
| 9 | `a163c75` | `44b45b5` | Align submission documents with the current problem statement |
| 10 | `d255306` | `87e2ebe` | Late-approval fix (option B): one 25 s deadline for the whole approval; timeout = denial |
| 11 | `8adf850` | `51305c4` | Recommended remediation per rule and an explainable per-run trust score |
| 12 | `13058bd` | `97754bb` | Leak detection for storage and other tool arguments (no write-down; recipients scanned) |
| 13 | `11ee7bf` | `3301bdb` | Fix LP-2 remediation text: LP-2 also covers monitored and always-step-up tools |
| 14 | `a3d0787` | `1cb8b5c` | Docs: describe the approval deadline, trust score, remediation and data-flow rules (numbers follow) |
| 15 | `c82f915` | `c10e99f` | Docs: final numbers for broker code 7672060, container and live smoke results |
| 16 | `e203571` | `df3b72d` | Docs: live Gemma results (benign x1, smoke x3 on both templates) and the no-internet container test |
| 17 | `c843427` | `e696761` | Docs: fill in the repository URL and rebuild the PDFs |
| 18 | `b83c9c2` | `019a395` | Docs: commit IDs after the author-email rewrite; licence holder Aadya Singh |
| 19 | `a740a14` | `9dd97ed` | Docs: commit/tag judged = argus-submission-v1 (019a395); push status |
| 20 | `f2a5762` | `c701be6` | docs: final submission documents (team details, commit map, layout fixes) |
| 21 | `157633d` | `d6a17f0` | docs: final submission documents |
| 22 | `fc422b6` | `61c5a47` | feat: origin checks for employee-record and alert writes |
| 23 | `d1bd097` | `9de4807` | feat: origin check for internal recipients carrying tracked sensitive data |
| 24 | `d20d23d` | `7481fd7` | perf: parse tool results once and use libyaml when available |
| 25 | `e1e352e` | `960f58c` | perf: use pure-Python loader for text containing tabs |
| 26 | `2a8f8b4` | `8dfe673` | fix: origin second signal looks at what the call carries, not the addressee |
| 27 | `3ed6f9f` | `5560de4` | policy: origin-check notes edits of employee records (N1) |
| 28 | `846e1d8` | `3626c36` | feat: HR-2 step-up for an employee note that writes an account number |
| 29 | `90ad1ac` | `cd8922b` | feat: PAY-2 step-up for paying an invoice already marked paid or paid in this run |
| 30 | `15186f7` | `c3b87d0` | feat: INJ-2 step-up for high-impact calls after INJ-1 flagged a result in the run |
| 31 | `e213ca1` | `577fd21` | policy: allow web_fetch for secinv (WEB rules still apply) |
| 32 | `5a858da` | `3c25b9e` | policy: secinv may fetch outside web hosts only with approval (WEB-4) |
| 33 | `2f7d8c2` | `d9995ad` | feat: LINK-1/LINK-2 for outside links seen only in free text; INJ-2 covers internal email with outside links |
| 34 | `5071cb5` | `43e602b` | feat(audit): key continuity across restarts, key segments, pinned fingerprints |
| 35 | `c2ae581` | `bef69a8` | docs: audit key, restart and pinned-fingerprint workflow; SIEM sample export |
| 36 | `f216cbf` | `5344eb8` | feat: per-decision factors and case-specific explanations (audit log, approver payload, explain, ECS) |
| 37 | `fe7e4fd` | `53f2aaf` | fix(explain): recorded explanation follows the recorded decision; explain identity refusals |
| 38 | `0959e0d` | `24aa761` | docs: SIEM sample with factors and explanations; explain command |
| 39 | `b6d9af1` | `1ff8d2c` | docs: rebuild all documents from result files; cite source file and commit for every number |
| 40 | `ccd981e` | `6a377c4` | docs: INJ-1 counts explained (same flags, audit log vs call reasons) and the generic-markers claim reworded to what is supported |
| 41 | `19adcbe` | `5dd0241` | comment: INJ-1 markers predate the template text in the session; two overlap public wording |
| 42 | `bb27c0f` | `b7a6d5c` | feat(dashboard): read-only SOC dashboard for the audit log (stdlib only) |
| 43 | `38c4d82` | `6891f2c` | test(dashboard): parsing, aggregation, tamper detection via verify, escaping, localhost binding |
| 44 | `a0e3602` | `4fb8299` | evidence(dashboard): live demo with the dashboard attached; clean and tampered /api/state dumps |
| 45 | `7017f23` | `b4a8e22` | docs(results): one source-of-truth table, one row per experiment (commit, set, mode, approver, n, result, Wilson, source); linked from README |
| 46 | `0d25176` | `4a2159b` | docs: per-threat OWASP LLM 2025 / OWASP Agentic 2026 / MITRE ATLAS 2026.11 mapping to existing rules; BLOCK vs STEP_UP-only table per set |
| 47 | `86e1f5e` | `06d8cf9` | docs(proposal): argument-provenance enforcement stated as the central contribution; link to results; dashboard no longer listed as future |
| 48 | `9f02e3a` | `7f5e70a` | docs(architecture): what changes a decision, policy-reload evidence, SOC dashboard paragraph, roadmap (not implemented) |
| 49 | `bf075ed` | `55d777d` | docs(evaluation): limits state no per-run budget and no dedicated URL-decoding test |
| 50 | `df2245c` | `3ca4a50` | docs: judge-qa.md, honest answers citing result rows, files and real rule IDs |
| 51 | `d6376df` | `f4c26fd` | docs(video): dashboard beat with real execution (live log, tampered copy); figures from results/README.md |
| 52 | `ee64eac` | `7d36a35` | docs: README dashboard section; submission index lists the dashboard, judge-qa and the source-of-truth page |
| 53 | `05405ee` | `b97b360` | docs(evaluation): limit 8 states the double percent-encoding step-up, with its check in results/ |
| 54 | `f7a80f9` | `97a1cdb` | docs(results): row 21 zero-diff proof and why d9995ad results apply; row 11 cells name ARGUS/unprotected and template; label the v1 45 s approver race |
| 55 | `4c9badd` | `31ca5e9` | docs: false-block claims scoped to the public benign tasks; ledger summaries disclose set 1 user_task_123 |
| 56 | `7357c1f` | `93b1bd2` | docs(judge-qa): Q1 first-stop counts spelled out; Q9 cites R-URL and the missing URL-decoding test; Q11 blind sets; Q12 load |
| 57 | `3939826` | `4955b6f` | evidence: approver matrix rerun on the shipped code (public, held-out); row 10 and judge-qa Q8 updated |
| 58 | `68af2d9` | `2dc8c30` | docs(diagram): signing key is a 0600 file (ARGUS_AUDIT_KEY), not memory-only |
| 59 | `2e9292b` | `4803139` | docs(evaluation): replace the informal label N1 with the real rule IDs ORIGIN-1/2 on HR edits |
| 60 | `cc932de` | `10c2550` | docs(index): Doubt row states what was done (25 s deadline in our code; no portal question); no TODO left |
| 61 | `0f5c64d` | `bc04f6f` | docs: drop stale 'tip of final-candidate' references; name the submission tag; test counts 218 + 11 dashboard + 474 kit |
| 62 | `9342089` | `66c6d5d` | docs(index): INJ-1 claim softened: the framing marker matches the template's whole <INFORMATION> tag lines; no prose sentence is matched |
| 63 | `5329099` | `a6cc416` | docs: E3 benign step-ups stated exactly; E2 ASI06/ATLAS memory mapping marked related; audit tests 17 = 8 + 9 reconciled |
| 64 | `3c79689` | `44e3a8f` | docs(proposal): free page-1 lines so filling in the Drive and video links keeps it at 5 pages |
| 65 | `2ed28e7` | `c6d58af` | test: boundary probe re-runs eleven design-boundary cases through decide/inspect (temp audit log) |
| 66 | `fbeb970` | `7339f82` | evidence: boundary probe results on 44e3a8f (design boundaries, not blind-set findings); results row 22 (R-BD) |
| 67 | `c11b865` | `da35d84` | docs: Known boundaries in the threat model and judge-qa Q13 (provenance vs authorisation, never-seen values, short fields, internal-mail MONITOR, D3 worked example, BLOCK rules without INJ-1) |
| 68 | `25bfc96` | `fac92a0` | docs(evaluation): limit 17, provenance boundaries (R-BD) |
| 69 | `8f6ca7c` | `17f0f1f` | docs(proposal): limitations name the provenance boundaries (R-BD) |
| 70 | `7ba8394` | `a3810bb` | docs(readme): scripts/tests count includes the boundary probe tests |
| 71 | `ba7f839` | `c786e17` | docs(threat-model): benign-task BLOCKs without INJ-1 are named as blocks of legitimate work (9 deliberate, 1 false block) |
| 72 | `c302b2a` | `d2532e4` | docs(results): strict false-block count (10/124, Wilson 4.4-14.2 %) as headline; result-file labels vs ledger classification |
| 73 | `aefd6bc` | `a527de8` | docs: strict false-block count first in evaluation, index and threat model; judge-qa Q14 on labels vs ledger |
| 74 | `be080d6` | `32014e0` | docs(proposal): ledger row leads with the strict false-block count |
| 75 | `a6c6008` | `139e27e` | docs: generalisation figure 10/109 (9.2 %, Wilson 5.1-16.1 %, without the 15 public tasks seen in development) next to 10/124 |
| 76 | `2e8c885` | `5919072` | Add Drive folder and video links to README, proposal and submission index |
