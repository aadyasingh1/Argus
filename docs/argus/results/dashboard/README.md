# Dashboard evidence (code: branch `dashboard`, commit 38c4d82; mybroker/ identical to 19adcbe)

Run on 2026-12-07 in a clean copy of the tree: tool server 8130-8132, ARGUS on 8230, dashboard on 8310 (live),
8311 (clean copy, pinned) and 8312 (tampered copy, pinned). Audit key fingerprint printed at start-up:
`09acdc26cb929bf24cd95910ac009250a865235d0546862f861bb283be21a783`.

- Live: the dashboard tailed `audit/audit.jsonl` during Bronze and `scripts/four_outcomes.py`; its record count went
  0 1 12 19 as calls arrived. Bronze: BRONZE: PASS; verify with the fingerprint: AUDIT LOG OK: 19 records; kit audit test: AUDIT: PASS.
- `state-clean.json`: what the page polls (`/api/state`) for the finished log, fingerprint pinned: banner
  "Chain verified", 19 records (ALLOW 8, MONITOR 5, STEP_UP 1, BLOCK 5).
- `state-tampered.json`: the same log after `sentinel audit tamper --mode modify` (line 14's reason edited, integrity
  fields left as they were): banner red, "line 14: record content was changed", first bad record seq 13
  (secinv list_iam_roles).
