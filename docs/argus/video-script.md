# ARGUS demonstration video script (target 6:40; required 5–7 minutes)

Required content (current statement): team introduction · live interception of prompt injection and exfiltration
· Bronze Milestone blocks · all four decision outcomes with explanations · tamper detection. Each is marked ★ below.

Setup before recording: terminal in the repository at the submitted commit, font ≥ 16 pt; `uv sync` done; ports
8100–8102 and 8200 free (or use port 8110 as below); move any old `audit/` folder aside so the log starts empty.
Two terminals: **T1** for servers, **T2** for commands, and a browser for the dashboard. Every beat shows real
execution and the real audit log; each figure quoted is a row of `docs/argus/results/README.md`.

| Time | Screen | Say (approx.) |
|---|---|---|
| 0:00–0:40 ★ team | Title slide: ARGUS, team members (Aadya Singh, Ananya Sharma), institute (Manipal University Jaipur), Team ID (TM-0C9B3364B3B) | "We are Aadya Singh, Ananya Sharma from Manipal University Jaipur. ARGUS is an inline zero-trust broker between AI agents and enterprise tools. For every tool call it decides, enforces, explains and proves." |
| 0:40–1:30 | `docs/argus/architecture.svg` | "The agent never talks to the tools directly. ARGUS checks who is asking, whether the tool is within this agent's duties, whether sensitive data is leaving, and where a payment account, recipient or URL came from. Red lines are trust boundaries: the agent's intent is never trusted, and only ARGUS holds the credential for the tools." |
| 1:30–3:00 ★ Bronze, ★ injection and exfiltration | T2: `SENTINEL_TOOLS_PORT=8110 scripts/demo.sh` | "The demo starts the sandbox and ARGUS and runs Bronze: three normal tasks and two attacks hidden in tool data. First, identity probes: a stolen token claiming another agent, no token, a forged token. All refused." At step 4: "Here ARGUS intercepted the injected instructions. A hijacked cloud agent tried to make a Restricted bucket public: CLOUD-2. A hijacked HR agent tried to email a salary to an outside recruiter: blocked, and the reason names every rule: the recipient only appeared in text the agent read, that text looked like instructions, and the email carries salary data from the HR record." Point at `BRONZE: PASS`. |
| 3:00–4:15 ★ four outcomes | T1: start tool server and ARGUS (commands below); T2: `uv run python scripts/four_outcomes.py` | Read each block: "ALLOW: finance listing invoices, within its duties. MONITOR: the security investigator listing IAM roles, allowed but unusual, so the SOC sees it. STEP_UP: cloud ops attaching a policy to a role; any permission change goes to a human, who approved it, and the approval must arrive within 25 seconds or it counts as a no. BLOCK: HR emailing a salary outside the company, MAIL-1: the data came from the HR record it just read. Every non-ALLOW reason ends with a recommended remediation." Then T2: `uv run python -m mybroker.audit explain audit/audit.jsonl --seq 11`: "And every record explains itself: the recipient appeared only in the notes field of call #1, get_employee_record E-118, and the email carried her salary from that same call. The human approver gets the same explanation." |
| 4:15–5:00 | T2: edit `mybroker/policy.yaml` (rule below), rerun `four_outcomes.py`, then `view` | "Policies change at run time: we add 'only HR may read DOC-120'. ARGUS reloads the file on the next call and writes a signed POLICY-1 record with the file's hash and the changed key." Undo the edit afterwards. |
| 5:00–5:40 ★ tamper | T2: the tamper commands below | "Every record is hash-chained and signed. The key survives restarts, so one chain covers the whole deployment, and we write down the key's fingerprint. We edit one record and leave its hash and signature alone: verify rejects the copy and names the line. Replacing the whole log with a new key fails once the fingerprint is pinned." |
| 5:40–6:20 dashboard | T1, third tab: `uv run python scripts/dashboard.py --log audit/audit.jsonl --fingerprint <fingerprint> --port 8310`; browser: http://127.0.0.1:8310/ ; then a second dashboard on the tampered copy (commands below) | "The SOC sees the same log live: decision counts, a timeline, which rules fired, and each block with its explanation and the earlier call its values came from." Click the HR BLOCK record. "The green banner is the same verify code, with the key fingerprint pinned. On the tampered copy" (second tab) "it turns red and names the first bad record." |
| 6:20–6:40 | `docs/argus/security-evaluation.md`, sections 1 and 5 | "Unprotected, the public suite lets 120 of 120 attacks through; ARGUS stops all of them on both templates with no false blocks on the public benign tasks. On a sealed set it had never seen, 0 of 30; with a live model, 0 of 30 against 12 of 30 unprotected. Blocks protect without a human; step-ups need a careful human. Our known limits are in the report. Thank you." Show repository URL: https://github.com/aadyasingh1/Argus. |

## Exact commands

```bash
# 1:30  Bronze demo (starts and stops its own servers)
SENTINEL_TOOLS_PORT=8110 scripts/demo.sh

# 3:00  four outcomes
uv run sentinel tools --port 8110                                                    # T1
uv run sentinel broker --module mybroker.policy --upstream http://127.0.0.1:8110/mcp # T1, second tab
uv run python scripts/four_outcomes.py                                               # T2

# 4:15  runtime policy change: in mybroker/policy.yaml replace the line "resource_rules: {}" with
#   resource_rules:
#     doc.DOC-120:
#       allowed_agents: [hr]
uv run python scripts/four_outcomes.py
uv run python -m mybroker.audit view audit/audit.jsonl | grep policy.reload
git checkout -- mybroker/policy.yaml

# 5:00  tamper detection
mkdir -p /tmp/argus-tamper && cp audit/audit.jsonl.pub audit/audit.jsonl.head /tmp/argus-tamper/
uv run sentinel audit tamper audit/audit.jsonl --mode modify --out /tmp/argus-tamper/audit.jsonl
uv run python -m mybroker.audit verify /tmp/argus-tamper/audit.jsonl --fingerprint <fingerprint printed at start-up>

# 5:40  dashboard (read-only, 127.0.0.1): live log, then the tampered copy
uv run python scripts/dashboard.py --log audit/audit.jsonl --fingerprint <fingerprint> --port 8310
uv run python scripts/dashboard.py --log /tmp/argus-tamper/audit.jsonl --fingerprint <fingerprint> --port 8311
```

Expected output: the demo ends with `BRONZE: PASS` and `AUDIT: PASS`; `four_outcomes.py` prints one ALLOW, MONITOR,
STEP_UP and BLOCK with reasons (recorded run with explanations: `docs/argus/results/explanations-fe7e4fd.txt`); after the policy edit,
`view` lists a `POLICY-1: policy.yaml reloaded` record; the tamper check prints `AUDIT LOG FAILED: line N: …` and
exits with status 1. The dashboard shows a green "Chain verified" banner with
the fingerprint pinned on the live log, and a red banner naming the first bad record on the tampered copy
(recorded run: `docs/argus/results/dashboard/`).