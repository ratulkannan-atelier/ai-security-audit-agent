# AI Security Audit Agent

**Finds, explains, and verifies security issues in a software project, worst first.**

*Kaggle AI Agents Intensive, Vibe Coding Capstone. Agents for Business track.*

![Point the agent at a repo; three real scanners run; the inspector ranks findings worst first and writes one fix each; an independent reviewer verifies each fix; the report holds any fix it cannot vouch for.](docs/architecture.svg)

Every finding comes from a real security scanner, never a model's guess, and a second independent agent verifies the one thing the model wrote freely before you are told a problem is fixed.

---

## The problem

"AI security scanner" is one of the most on-trend agent ideas right now, and most versions ship the same way: a language model reads your code and tells you what looks unsafe. In most domains a confident guess is a minor annoyance. In security it is the whole risk. A model that invents a vulnerability wastes an engineer's afternoon. A model that misses a real one, a hardcoded AWS key, an IAM policy granting every action on every resource, a storage bucket open to the public internet, leaves the door open while reporting all clear. Both failures cost real money, which is why this sits in the Agents for Business track: what is on the line is the cost of a breach and the hours lost chasing false alarms.

And you cannot tell a hallucinated finding from a real one by reading the report. They look identical.

---

## What it does

Trust here is structural, not a matter of how confident the writing sounds. Three things make that true.

**Every finding traces to a real tool run.** Real scanners do the finding: gitleaks for secrets, checkov for cloud misconfiguration, trivy for vulnerable dependencies. If a scanner did not surface it, it is not reported. No guessed findings.

**The model's job is narrow and bounded.** Grouping, severity, and worst-first ranking are deterministic, traced to tool output, and the model never touches them. Its one job in the whole pipeline is writing a single plain-language fix sentence per finding.

**A separate agent checks that sentence before you see it.** An independent reviewer agent reads each suggested fix, judges it in both orders, and trusts the verdict only when both agree. A fix it cannot vouch for is held for human review while the finding still shows loudly, with its severity and rank intact.

---

## How it works

Point the agent at a repo. From there, the flow runs in five stages.

The MCP scanner server wraps three real tools as callable tools: gitleaks for exposed secrets, checkov for cloud misconfiguration and over-permissioned access, and trivy for vulnerable dependencies. All three fire against the target repo before any reasoning happens.

The inspector agent turns that raw tool output into a report. It maps each finding to a category, groups by category, assigns severity (rounding up when a finding spans bands, since under-calling severity is the dangerous error in security), and ranks everything worst first. All four of those steps are deterministic code. Only the last step calls a model, once per finding, to write one plain-language remediation sentence. That sentence is the only thing in the entire inspector that the model wrote freely, and it is written to shared session state as `inspector_findings`.

The reviewer agent picks it up from there. It reads `inspector_findings`, runs deterministic pre-checks, and then judges the one thing worth judging: is each suggested fix faithful to its finding and safe to follow. It runs that judgment in both orders, finding first and fix first, and trusts the verdict only when both agree. If a finding has no fix to check, the reviewer skips the model entirely rather than judging an empty input. The reviewer writes its own overlay, `reviewer_findings`, and never edits the inspector's records.

What reaches you is the audit report: findings ranked worst first, a reviewed fix next to each one, and any fix the reviewer could not vouch for held for human review, its finding still shown at full severity and rank.

---

## Proof it works

Claims are cheap. Here is what was actually run.

**The pipeline finds the five and leaves the three.** `demo_repo/` is a deliberately broken fixture with five planted problems (exposed secrets, over-permissioned access, public exposure, missing encryption, vulnerable dependency) and three clean items that a correct scan must leave silent. A model-free scorecard diffs the real inspector output against a hand-verified answer key on three checks: all five found with the right rule IDs, all three clean items silent, ranking worst first. Real result:

```
5/5 planted problems found
3/3 clean items silent
worst-first ranking OK
RESULT: PASS
```

**The reviewer catches a bad fix and clears a good one.** A scorecard only proves the finder finds. The reviewer's own claim, that it can tell a faithful fix from an unfaithful one, needed its own live test. Run against a genuine remediation and a deliberately planted bad one: the genuine fix cleared as `faithful` in both orders, the planted bad fix was caught as `unfaithful` in both orders. Neither a rubber stamp nor an over-rejecter, confirmed on a real run, not a designed-in assumption.

---

## Course concepts

| Concept | Where it lives | Status |
|---|---|---|
| Multi-agent system | The inspector and the independent reviewer, coordinating through shared session state, never through direct calls to each other | Core |
| MCP server | The scanner layer: gitleaks, checkov, and trivy wrapped as callable tools behind a local MCP server | Core |
| Security | The whole project. Every finding traces to a real tool run, the model's role is bounded to two narrow steps, and a second agent checks the one thing the first wrote freely | Core |
| Evaluation | A model-free scorecard that diffs real inspector output against a hidden answer key, backed by a pytest regression guard | Core |

---

## Quickstart

### Prerequisites

- **Python 3.11 to 3.13** (verified with 3.12.6)
- **uv**, for the virtual environment and dependency sync (verified with 0.11.21)
- **gitleaks** and **trivy**, installed on the host and available on your system PATH. These are not managed by `uv` and will not install themselves; a clean checkout without them fails with `gitleaks binary not found` or `trivy binary not found`. checkov is managed automatically by `uv` and needs no separate install.

### Setup

```powershell
# 1. Create the virtual environment
uv venv

# 2. Activate it
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Unix/macOS:
# source .venv/bin/activate

# 3. Sync dependencies from uv.lock
uv sync
```

### Environment variables

- `GEMINI_API_KEY`: required for live model calls (fix generation and reviewer judgment).
- `INTEGRATION_TEST`: set to `TRUE` to run model-free. Fix fields are replaced with a plain `[remediation fix skipped in test mode]` marker rather than a real model call, which reproduces exactly and costs no quota. Unset it, with `GEMINI_API_KEY` set, to get real generated fixes and real reviewer judgments.

### Run the audit

```powershell
# PowerShell
$env:INTEGRATION_TEST="TRUE"
uv run adk run app "Audit demo_repo"
```

```bash
# Unix/macOS
INTEGRATION_TEST=TRUE uv run adk run app "Audit demo_repo"
```

Verified output against `demo_repo/`, model-free:

```
[root_agent]: # Security Audit Findings Report (Cloud Pillar)
1. **[Critical] Exposed Secrets**
   - **Rule/Check IDs**: aws-access-token
   - **Locations**: `demo_repo/terraform/variables.tf` (line 4), `demo_repo/app/config.py` (line 4)
   - **Suggested Fix**: [remediation fix skipped in test mode]
2. **[Critical] Public Exposure**
   - **Rule/Check IDs**: CKV2_AWS_6, CKV_AWS_24, CKV_AWS_53, CKV_AWS_54, CKV_AWS_55, CKV_AWS_56
   - **Locations**: `main.tf` (line 12), `main.tf` (line 22), `main.tf` (line 8)
   - **Suggested Fix**: [remediation fix skipped in test mode]
3. **[Critical] Vulnerable Dependency**
   - **Rule/Check IDs**: CVE-2020-14343
   - **Locations**: `requirements.txt`
   - **Suggested Fix**: [remediation fix skipped in test mode]
4. **[High] Over Permissioned Access**
   - **Rule/Check IDs**: CKV_AWS_355, CKV_AWS_62, CKV_AWS_63
   - **Locations**: `iam.tf` (line 2)
   - **Suggested Fix**: [remediation fix skipped in test mode]
5. **[Medium] Missing Encryption**
   - **Rule/Check IDs**: CKV_AWS_145, CKV_AWS_16
   - **Locations**: `main.tf` (line 35), `main.tf` (line 8)
   - **Suggested Fix**: [remediation fix skipped in test mode]
```

Drop `INTEGRATION_TEST` and set `GEMINI_API_KEY` for a live run with real suggested fixes and a real reviewer pass, at the cost of model calls against your quota.

### Run the scorecard

```powershell
# PowerShell
$env:INTEGRATION_TEST="TRUE"
uv run python -m evals.scorecard
```

```bash
# Unix/macOS
INTEGRATION_TEST=TRUE uv run python -m evals.scorecard
```

Verified output:

```
Running Scorecard Evaluation Harness...
Security Audit Scorecard (demo_repo, real scanners, no model)
  Planted problems found : 5 / 5
  Clean items silent     : 3 / 3
  Worst-first ranking    : OK
  RESULT                 : PASS
```

Run this from the workspace root; the ADK runner maps `app` and `demo_repo` as relative folders, so both commands above assume you are in the top-level project directory.

---

## Repository layout

```
.
├── .gitignore
├── AGENTS.md                       # always-on rulebook
├── GEMINI.md                        # ADK-native project instructions
├── PROJECT_CONTEXT.md               # single source of truth for design and current build state
├── README.md
├── agents-cli-manifest.yaml         # agents-cli project manifest
├── deployment_metadata.json         # agents-cli deployment scaffolding metadata
├── pyproject.toml                   # Python project and dependency definition
├── uv.lock                          # locked dependency versions for uv sync
├── app/                             # the two agents
│   ├── .adk/
│   │   └── session.db               # local ADK runtime session store
│   ├── __init__.py
│   ├── agent.py                     # inspector and reviewer pipelines
│   ├── agent_runtime_app.py         # ADK runtime entrypoint
│   └── app_utils/
│       ├── telemetry.py
│       └── typing.py
├── demo_repo/                       # deliberately broken fixture: five planted problems, three clean items
│   ├── README.md
│   ├── app/
│   │   ├── config.py
│   │   ├── main.py
│   │   └── requirements.txt
│   └── terraform/
│       ├── iam.tf
│       ├── main.tf
│       └── variables.tf
├── deployment/                      # Terraform deployment scaffolding, dry-run only, not deployed in version 1
├── docs/
│   ├── architecture.svg             # the hero diagram
│   └── decision-log.md              # dated decisions, trades, and incidents from real runs
├── evals/                           # the answer key and evaluation harness
│   ├── expected_findings.md         # the answer key, human-readable
│   ├── expected_findings.yaml       # the answer key, machine-readable
│   ├── reviewer_fixtures.json       # genuine and planted-bad fixes used to prove the reviewer
│   └── scorecard.py                 # model-free diff of real inspector output against the answer key
├── mcp_server/                      # the scanner tools behind MCP
│   └── server.py                    # scan_secrets, scan_cloud_config, scan_dependencies
└── tests/                           # unit, integration, and eval-harness tests
    ├── eval/
    │   ├── datasets/
    │   └── eval_config.yaml
    ├── integration/
    │   ├── test_agent.py
    │   ├── test_agent_runtime_app.py
    │   ├── test_inspector.py
    │   ├── test_reviewer.py
    │   └── test_scorecard.py        # pytest guard wrapping the scorecard for CI
    └── unit/
        ├── test_dummy.py
        └── test_mcp_server.py
```

The answer key lives in `evals/`, outside `demo_repo/`, deliberately. If the inspector could read its own answers, the evaluation would prove nothing.

---

## Design notes

Three decisions carried the whole build, and each one exists because the alternative was tried, or considered, and rejected for a concrete reason.

**Real tools, not model guessing.** A model that "spots" a vulnerability will also invent one. Findings here come from gitleaks, checkov, and trivy, wrapped behind an MCP server. The model never scans; it only reasons about what a scanner already proved.

**Fail loud, never silently.** A missing or unparseable tool output raises an error. It never falls back to something that looks like a clean result. The same rule applies to the model layer: if the inspector's fix-generation call fails, the record shows `[fix generation unavailable: model call failed]` rather than a plausible-looking sentence standing in for a real one. A security tool that quietly hides its own failures is worse than one that has none, because it teaches you to trust it.

**The reviewer is advisory, not authoritative, on purpose.** It has zero power over findings, severity, category, or ranking, all of which stay deterministic and traced to a real tool run. Its judgment touches exactly one thing: whether the one sentence the inspector's model wrote freely, the suggested fix, is faithful and safe. It runs that judgment in both orders (finding first, fix first) and only trusts a verdict both orders agree on, an adapted version of the swap calibration technique. It does not write a replacement fix if it disagrees; authoring a fix and grading that fix in the same breath is the exact failure mode a second agent exists to catch. An unfaithful fix is held behind a human-review marker, not deleted, and the finding still shows at full severity.

None of this was designed correctly on the first attempt. Version pins drifted (a checkov check ID that no longer fires in 3.3.6, an assumed regex for AWS keys that missed the tool's real base32 rule), a model-version alias shifted underneath a working call, and a markdown-fenced model reply broke a strict JSON parser mid-run. Every one of these was only caught by running the real tool, not by reviewing the design. The full incident log, with what broke and exactly how it was diagnosed and fixed, is in [`docs/decision-log.md`](docs/decision-log.md).

---

## Scope

**Version 1, built and confirmed:** the cloud and setup pillar. Five checks (exposed secrets, over-permissioned access, public exposure, missing encryption, vulnerable dependency), worst-first ranking, a suggested fix per finding, and independent review of each fix. All of it running against real tool output, all of it verified on live runs, not designed and assumed correct.

**Version 2, a deliberate deferral, not a gap:** the AI-era pillar sits on top of version 1 once it runs end to end. That includes unsafe AI-usage checks (exposed model endpoints, missing guardrails, secrets leaking into prompts), over-broad agent permissions, an invisible-character payload scan, and an input shield that treats scanned code as data rather than instructions. None of this was skipped for lack of time; it was sequenced deliberately behind a complete, verified version 1, because one finished pillar beats two half-built ones.

**Explicitly out of scope:** a second threat-modeling framework alongside the project's own pillar structure, a self-healing developer lifecycle, ambient event-driven plumbing (Pub/Sub, a FastAPI listener), a mid-run human approval step, and a web frontend. This agent runs when pointed at a repo and reports; it does not run continuously, and the public GitHub repo is the project link, not a hosted UI.

---

## Acknowledgements

Built for the Kaggle "AI Agents Intensive Vibe Coding Capstone," Agents for Business track, using Google's ADK 2.0 and `agents-cli`. Scanning powered by [gitleaks](https://github.com/gitleaks/gitleaks), [checkov](https://github.com/bridgecrewio/checkov), and [trivy](https://github.com/aquasecurity/trivy).

