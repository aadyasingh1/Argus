# Changelog

Changes to the Sentinel Sandbox are listed here. If an update is released during the contest, check this file to
see what changed and whether it affects your broker.

## ARGUS (this repository; the kit itself is unchanged)

- **final-candidate `0959e0d`**: audit key file with continuity across restarts, key segments and pinned
  fingerprints (`5071cb5`); per-decision factors and case-specific explanations in the audit log, approver request,
  `explain` command and ECS export (`f216cbf`, `fe7e4fd`); result files behind every documented number
  (`docs/argus/results/`). Decisions identical to `2f7d8c2` (`docs/argus/results/zero-diff-audit-factors.txt`).
- **`2f7d8c2`**: LINK-1/LINK-2, INJ-2 for internal email with outside links. Earlier on the same line: origin checks
  for HR edits, alert status and internal recipients; PAY-2; HR-2; INJ-2; WEB-4; results parsed once.
- **v1 `argus-submission-v1` (`157633d`, broker code `11ee7bf`)**: first submission.

## 1.1.0 (2026-11)

First public release, for ZeroTrust AI (Techfest 2026-27).

- Acme Global environment: 5 agents, 26 tools, 15 benign tasks and 8 public attacks.
- `sentinel tools`, `sentinel broker` and `sentinel check` with `bronze`, `smoke`, `benign` and `full` suites, in
  replay and live (`gemma4:e4b-it-q4_K_M` through Ollama) modes.
- Broker kit with `decide()` and `inspect()`, plus optional `record()` and `on_error()` hooks.
- Identity probes, decision reconciliation and approver accounting in every `sentinel check` run.
- Audit-log contract and the `sentinel audit test` / `sentinel audit tamper` commands.
- `Dockerfile.broker`: the reference container for judging.
- Documentation in `docs/`, and the problem statement, summary and student guide in `docs/contest/`.
