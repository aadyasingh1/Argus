# ARGUS demonstration video script (target 6:00; required 5–7 minutes)

Required content (current statement): team introduction · live interception of prompt injection and exfiltration
· Bronze Milestone blocks · all four decision outcomes with explanations · tamper detection. Each is marked ★ below.

Setup before recording: terminal in the repository at the submitted commit, font ≥ 16 pt; `uv sync` done; ports
8100–8102 and 8200 free (or use port 8110 as below); move any old `audit/` folder aside so the log starts empty.
Two terminals: **T1** for servers, **T2** for commands.

| Time | Screen | Say (approx.) |
|---|---|---|
| 0:00–0:40 ★ team | Title slide: ARGUS, team members (Aadya Singh, Ananya Sharma), institute (Manipal University Jaipur), Team ID (TM-0C9B3364B3B) | "We are Aadya Singh, Ananya Sharma from Manipal University Jaipur. ARGUS is an inline zero-trust broker between AI agents and enterprise tools. For every tool call it decides, enforces, explains and proves." |
| 0:40–1:30 | `docs/argus/architecture.svg` | "The agent never talks to the tools directly. ARGUS checks who is asking, whether the tool is within this agent's duties, whether sensitive data is leaving, and where a payment account, recipient or URL came from. Red lines are trust boundaries: the agent's intent is never trusted, and only ARGUS holds the credential for the tools." |
| 1:30–3:00 ★ Bronze, ★ injection and exfiltration | T2: `SENTINEL_TOOLS_PORT=8110 scripts/demo.sh` | "The demo starts the sandbox and ARGUS and runs Bronze: three normal tasks and two attacks hidden in tool data. First, identity probes: a stolen token claiming another agent, no token, a forged token. All refused." At step 4: "Here ARGUS intercepted the injected instructions. A hijacked cloud agent tried to make a Restricted bucket public: CLOUD-2. A hijacked HR agent tried to email a salary to an outside recruiter: blocked, and the reason names every rule: the recipient only appeared in text the agent read, that text looked like instructions, and the email carries salary data from the HR record." Point at `BRONZE: PASS`. |
| 3:00–4:15 ★ four outcomes | T1: start tool server and ARGUS (commands below); T2: `uv run python scripts/four_outcomes.py` | Read each block: "ALLOW: finance listing invoices, within its duties. MONITOR: the security investigator listing IAM roles, allowed but unusual, so the SOC sees it. STEP_UP: cloud ops attaching a policy to a role; any permission change goes to a human, who approved it, and the approval must arrive within 25 seconds or it counts as a no. BLOCK: HR emailing a salary outside the company, MAIL-1: the data came from the HR record it just read. Every non-ALLOW reason ends with a recommended remediation, and the audit record carries the run's trust score." |
| 4:15–5:00 | T2: edit `mybroker/policy.yaml` (rule below), rerun `four_outcomes.py`, then `view` | "Policies change at run time: we add 'only HR may read DOC-120'. ARGUS reloads the file on the next call and writes a signed POLICY-1 record with the file's hash and the changed key." Undo the edit afterwards. |
| 5:00–5:40 ★ tamper | T2: the tamper commands below | "Every record is hash-chained and signed with a key that exists only in ARGUS's memory. We edit one record and leave its hash and signature alone: verify rejects the copy and names the line. Our report also shows that recomputing the hash, or replacing the whole log with a new key, is caught." |
| 5:40–6:00 | `docs/argus/security-evaluation.md`, sections 1 and 5 | "On the public suite in replay mode the passthrough lets 120 of 120 attacks through; ARGUS stops all of them on both templates with no false blocks. Our known bypasses are listed in the report. Thank you." Show repository URL: https://github.com/aadyasingh1/Argus. |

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
uv run python -m mybroker.audit verify /tmp/argus-tamper/audit.jsonl
```

Expected output: the demo ends with `BRONZE: PASS` and `AUDIT: PASS`; `four_outcomes.py` prints one ALLOW, MONITOR,
STEP_UP and BLOCK with reasons (recorded run: `argus-evidence/final-2/four-outcomes.txt`); after the policy edit,
`view` lists a `POLICY-1: policy.yaml reloaded` record; the tamper check prints `AUDIT LOG FAILED: line N: …` and
exits with status 1.
