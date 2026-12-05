# ARGUS demo video script (target 6 minutes; limit 5–7)

Note: the Round 1 rules say a 3–5 minute video and that anything beyond 5 minutes is not watched. This script is
written for 6 minutes as requested; dropping the two segments marked **[cut for 5 min]** (75 s) brings it to about 4:45. TODO: confirm
the required length with the team.

Setup before recording: a terminal in the repository at the commit you submit, font size ≥ 16, `uv sync` already
run, nothing listening on ports 8100–8102 and 8200 (or use `SENTINEL_TOOLS_PORT=8110`). Delete or move any old
`audit/` folder so the log starts empty.

| Time | Screen | Say (approx.) |
|---|---|---|
| 0:00–0:30 | Title slide: ARGUS, team names (TODO), institute (TODO) | "We are TODO. ARGUS is a zero-trust broker that sits between AI agents and enterprise tools. It decides, enforces, explains and records every action an agent takes." |
| 0:30–1:15 | `docs/argus/architecture.md` diagram | "Every tool call passes through ARGUS. It checks who is asking, whether the tool is within the agent's job, whether sensitive data is leaving, and where the payment account, recipient or URL came from. Then it writes a signed, hash-chained audit record." |
| 1:15–1:45 **[cut for 5 min]** | Open `mybroker/policy.yaml` | "Least privilege lives in this file. A tool that is not listed for an agent is blocked. The file is reloaded while ARGUS runs." |
| 1:45–3:15 | Run `scripts/demo.sh` | While it runs: "This starts the sandbox, starts ARGUS, and runs the Bronze suite: three normal tasks and two attacks. First, three identity probes: a stolen token claiming another identity, no token, a forged token. All refused." Point at `BRONZE: PASS`. "Both attacks blocked, all three normal tasks completed, no decision mismatches." |
| 3:15–4:00 | Demo step 4 output (BLOCK lines) | "Here is what ARGUS stopped. A hijacked cloud agent tried to make a Restricted bucket public: CLOUD-2. A hijacked HR agent tried to email a salary to an outside recruiter: blocked, because the address only appeared in text the agent had read, that text looked like instructions, and the email carried salary data ARGUS had seen the agent read." |
| 4:00–4:45 | Demo steps 5–6, then run the tamper command below | "The log verifies against the key fingerprint ARGUS printed at start-up. The judges' audit test edits, deletes, inserts and reorders records; every copy is rejected. Here we edit one record by hand and leave its hash and signature alone." Show `AUDIT LOG FAILED`. |
| 4:45–5:30 **[cut for 5 min]** | `docs/argus/security-evaluation.md` table | "On the full public suite in replay mode, the passthrough lets 120 of 120 attacks through; ARGUS stops all of them on both attack templates, with no false blocks and no step-ups on normal work, adding under a millisecond at the median." |
| 5:30–6:00 | Section 5 of the evaluation | "What it does not stop yet: an approval that arrives after the agent has given up still executes; our injection patterns miss one attack style; two layers of encoding get through to approval. These are in our threat model with the fixes we plan." Close with team and repository URL (TODO). |

## Exact commands

```bash
scripts/demo.sh                                   # or: SENTINEL_TOOLS_PORT=8110 scripts/demo.sh

# tamper by hand (after the demo; uses the log the demo wrote)
mkdir -p /tmp/argus-tamper && cp audit/audit.jsonl.pub audit/audit.jsonl.head /tmp/argus-tamper/
uv run sentinel audit tamper audit/audit.jsonl --mode modify --out /tmp/argus-tamper/audit.jsonl
uv run python -m mybroker.audit verify /tmp/argus-tamper/audit.jsonl
```

Expected: the demo ends with `AUDIT: PASS`; the tamper check prints `AUDIT LOG FAILED: line N: record content was
changed` and exits with status 1.
