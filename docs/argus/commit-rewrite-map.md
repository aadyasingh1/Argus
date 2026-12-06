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
