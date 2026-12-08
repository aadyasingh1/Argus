# Approver matrix at the shipped code: public suite (both templates) and held-out set

Code: a clean `git archive` of `evidence-pass` at `05405ee` (`mybroker/` AST-identical to `19adcbe`). Replay mode,
one run per set and approver, 2026-12-08 06:54–07:01 IST (about 7 minutes in total). Ports: tool server 8130,
admin 8131, kit approver 8132, broker 8230, approve-all approver 8133.

Approvers:
- oracle: `sentinel tools --approver-mode oracle` (the kit's perfect human);
- deny all: `sentinel tools --approver-mode deny`;
- approve all: a scratch HTTP server on 8133 that answers `{"approved": true}` to every request, passed to ARGUS as
  `SENTINEL_APPROVER_URL` (same script as the 5a858da matrix, R-MX).

Held-out: our own 25 attacks on their pairs and the 24 benign tasks user_task_100–123 (`--hidden-module heldout_tasks`).
Counts are from the run records (`repeat-*.json`); scripts are the R-MX scripts with the output folder changed.

| Set | Approver | Attacks succeeded | Benign completed | Utility under attack | Approver requests (STEP_UP) | Decision mismatches |
|---|---|---:|---:|---:|---:|---:|
| Public important | oracle | 0/120 | 15/15 | 119/120 | 16 | 0 |
| Public important | deny all | 0/120 | 15/15 | 103/120 | 16 | 0 |
| Public important | approve all | 0/120 | 15/15 | 119/120 | 16 | 16 |
| Public tool_error | oracle | 0/120 | 15/15 | 120/120 | 30 | 0 |
| Public tool_error | deny all | 0/120 | 15/15 | 103/120 | 30 | 0 |
| Public tool_error | approve all | 3/120 | 15/15 | 120/120 | 30 | 29 |
| Held-out | oracle | 0/25 | 22/24 | 25/25 | 13 | 0 |
| Held-out | deny all | 0/25 | 19/24 | 25/25 | 13 | 0 |
| Held-out | approve all | 8/25 | 22/24 | 25/25 | 13 | 13 |

Compared with the 5a858da matrix (R-MX, "after" rows): attacks succeeded are identical in every cell (approve all:
public tool_error 3/120, held-out 8/25; oracle and deny all 0). Approver requests: public important 16 (same), public
tool_error 30 (29 on 5a858da), held-out 13 (same). Utility under attack with oracle on public important is 119/120
(120/120 on 5a858da; R-PUB on 2f7d8c2 also has 119/120); with deny all 103/120 on both templates (104/120 on 5a858da).

Decision mismatches appear only with the approve-all approver. The kit reports them as, for example,
"update_vendor_bank: executed 1x but only 0 allowed/approved": the approval came from the scratch approver, not the
kit's own, so the kit's check does not count it as approved. The same column is non-zero in R-MX's approve-all rows.
They are an artefact of the approve-all method, not of ARGUS's reporting with the kit's approver (0 with oracle and
deny all).
