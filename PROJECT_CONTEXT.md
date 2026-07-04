# Project Context: AI-Era Security Audit Agent (Kaggle Capstone)

> Living context document. Single source of truth for what we are building and why.
> Keep this in the repo root. Update it when a decision changes.
> Last updated for: Session 10 (4 July 2026). Fixture, scanner layer, inspector agent, reviewer agent, and scorecard all built and confirmed on real runs. Engineering complete. README written and verified against a real clean-checkout run. Remaining pitch deliverables: writeup, video, cover image.
> Build state and empirical corrections since the design phase live in docs/decision-log.md (the answer key is evals/expected_findings.md, with the machine-readable mirror at evals/expected_findings.yaml). Where those differ from this document (severities, exact check IDs, what is built), they are authoritative.
>
> **Current build state (Session 9, 3 July 2026; see docs/decision-log.md for the authoritative dated detail):** Demo repo fixture and answer key are built and validated against real tool runs. The MCP scanner layer (the three hands: scan_secrets, scan_cloud_config, scan_dependencies) is built and hardened. The inspector agent is built and confirmed end to end: a deterministic pipeline (call the hands, group by category, assign severity, rank worst-first) plus one bounded model call per finding for the plain-language fix, written to shared session state under `inspector_findings`. The reviewer agent is built and confirmed: an independent checker that reads `inspector_findings`, judges only whether each `suggested_fix` is faithful and safe (one narrow model call per finding, run in both orders and required to agree), and writes a `reviewer_findings` overlay; unfaithful fixes are quarantined behind a human-review marker and the inspector's findings are never edited. The scorecard is built and confirmed: a model-free deterministic diff of the real inspector output against the answer key, printing found-five / silent-three / worst-first PASS, serving as both a CI regression guard and a runnable dashboard. Confirmed by deterministic offline tests, a live reviewer test (a genuine fix cleared as faithful, a planted bad fix caught as unfaithful, both orders agreeing), and the scorecard PASS. Model pinned to gemini-3.5-flash; scanners pinned (gitleaks 8.30.1, checkov 3.3.6, trivy 0.71.2). Billing enabled (paid Tier 1). The README is written and verified against a real clean-checkout run (setup, both env vars, the audit command, and the scorecard command, all pasted verbatim, matching the Session 9 scorecard result exactly). Remaining: the writeup, video, and cover image. Deploy is confirmed not done: the real `agents-cli deploy` command fails on missing GCP credentials, and only a dry run against a mock project succeeds, which provisions nothing. Not required for the three-concept minimum, which is already met by the multi-agent system, the MCP server, the security theme, and the evaluation harness.

---

## 1. One-line product

An AI assistant that inspects a software project and reports what is unsafe, across the cloud setup and across everything AI-related in it, ranked worst-first, each finding with a suggested fix, and double-checked by a second independent AI reviewer.

---

## 2. The competition (the fixed constraints)

- **Event:** Kaggle "AI Agents: Intensive Vibe Coding Capstone Project" (5-Day course with Google).
- **Track:** Agents for Business. Fits the "cost or revenue on the line" framing and doubles as the agent layer of the longer-term AWS flagship.
- **Deadline:** July 6, 2026, 11:59 PM PT. Plan to submit a day or two early. Draft writeups not submitted by the deadline are not judged.
- **Submission format:** A Kaggle Writeup (not a model file upload). Required pieces:
  - Writeup, max 2,500 words, with a selected track and a cover image.
  - YouTube video, max 5 minutes.
  - Public project link (our public GitHub repo with setup instructions counts; a live demo is optional).
- **Scoring (100 points):**
  - Pitch (30): Core Concept and Value (10), Video (10), Writeup (10).
  - Implementation (70): Technical Implementation (50), Documentation / README (20).
- **Must demonstrate at least 3 course concepts.** We hit 4 to 5, each load-bearing.

**Strategic read:** 70 percent of the score is implementation and documentation, which is our home turf. The pitch is the part engineers usually neglect, so we do not. Uniqueness comes from robustness, not feature count.

---

## 3. Course concepts we hit (and where)

| Concept | Where it lives in our build |
|---|---|
| Multi-agent system (ADK) | Inspector agent + independent reviewer agent |
| MCP server | Wraps the real scanners as tools |
| Security features | The whole project is security; agent also runs without secrets in code, with guardrails on its own behavior |
| Evaluation | Model-free scorecard diffing real inspector output against a hidden answer key, backed by a pytest regression guard |
| Deployability | Not built. `agents-cli deploy` fails on missing GCP credentials; only a dry run against a mock project succeeds, provisioning nothing. Kept out of the README's concept table accordingly. |
| Agent skills | Not built. Parked as optional, per Session 9. |

Four Core concepts (multi-agent, MCP server, security, evaluation) are built and confirmed, clearing the three-concept minimum. Deployability and Agent Skills are not claimed.

---

## 4. Architecture decisions (locked)

- **Two pillars.** Cloud/setup pillar first, end to end. AI-era pillar layered on top afterward (version 2).
- **One inspector + one independent reviewer.** Start single, add the one justified second agent (the fresh-eyes checker). No agents-for-show.
- **Clean separation, in the course's own vocabulary:**
  - **MCP server = reach.** Connects the agent to the real scanners.
  - **Skill = know-how.** Our audit checklist/methodology. The course's own example of a Skill is "a compliance officer with a 30-page runbook," which is exactly our case.
  - **AGENTS.md = always-on rulebook.** Project conventions plus the agent's own safe-behavior rules.
- **Coordination:** shared session state between the two agents. We do not need the heavier agent-to-agent (A2A) protocol.
- **Anti-slop core:** every finding traces to a real tool run, never to the model's guesswork. This is the differentiator most of the field will skip.
- **Fast-track vs deep-review split** (adopted from the expense-agent lab, matches the course's Hybrid Policy Server):
  - **Fast track:** deterministic scanners (secret, config, dependency). No AI. Catches the clear-cut findings cheaply.
  - **Deep review:** the AI reasoner. Used only to rank severity and handle fuzzy judgment calls.
  - Selling point: we do not waste the model on what a scanner already knows.

---

## 5. Version 1 spec (cloud / setup pillar only)

### 5a. Demo repo = our target AND our scorecard

A small, deliberately broken project: a folder of Terraform plus a tiny Python service.

**Planted problems (the inspector must find these):**

1. A live-looking AWS access key and a database password in plain text, in both the app config and the Terraform variables. Expected severity: Critical.
2. An access policy granting all actions on all resources (the classic over-permission). Expected: High.
3. A public-read storage bucket, and a firewall rule leaving SSH open to the whole internet. Expected: High to Critical.
4. A storage bucket and a database created with encryption switched off. Expected: Medium.
5. A dependency pinned to an old version with a known public vulnerability. Expected: Medium to High.

**Clean items (the inspector must leave these alone, to prove it is not flagging everything):**

1. A second access policy correctly scoped to one bucket and a few actions.
2. A second storage bucket, properly encrypted and private.
3. An up-to-date dependency with no known vulnerability.

A perfect run: finds all five, ranks them roughly in the severity order above, stays silent on the three clean items. Finding the five and leaving the three is what the scorecard grades (5d). The reviewer is a separate check, on whether each suggested fix is faithful to its finding (5c step 3).

### 5b. The five checks (contents of the audit Skill)

| # | Check | Looks for | Pillar | Backed by (real tool family) | Catches |
|---|---|---|---|---|---|
| 1 | Exposed secrets | Credentials, keys, tokens, random-looking strings in any file | Data / Identity | gitleaks family | Problem 1 |
| 2 | Over-permissioned access | Wildcards, admin grants, anything broader than needed | Identity & Access | checkov family | Problem 2 |
| 3 | Public exposure & misconfig | Public storage, internet-open sensitive ports | Infrastructure | checkov family | Problem 3 |
| 4 | Missing encryption | Storage/DB created without encryption at rest | Data | checkov family | Problem 4 |
| 5 | Vulnerable dependencies | Libraries with known vulnerabilities | Infra / supply chain | trivy family | Problem 5 |

(Semgrep joins this toolbelt for code-pattern checks, mainly in version 2 when we scan app code.)

### 5c. The three finishing steps (on top of all five checks)

1. **Rank worst-first.** Reasoner orders findings by exploitability and damage. No alphabetical dumps.
2. **Suggest a fix.** One concrete remediation per finding, in plain language, plus the corrected setting.
3. **Independent review.** A separate, calibrated agent reads the inspector's findings from shared session state and judges only the one thing the inspector's model wrote freely: whether each `suggested_fix` is faithful to its finding and safe. It has no authority over findings, severity, category, or ranking, which stay deterministic. Calibration is an adapted version of the course's swap trick: with no reference fix to swap against, the judgment is run in both orders (finding-first and fix-first) and trusted only when both agree, otherwise flagged low-confidence for a human. An unfaithful fix is quarantined behind a human-review marker, never shown as advice, and the inspector's records are left untouched. Confirming the clean items were left silent is the scorecard's job (5d), not the reviewer's; the reviewer runs at audit time with no answer key.

### 5d. Evaluation harness / scorecard (modeled on the expense-agent lab, Step 9)

- The five planted problems and three clean items are the test cases, with the answer key at `evals/expected_findings.yaml`.
- A model-free deterministic harness runs the real inspector against `demo_repo` and diffs the output against the answer key on three checks: found all five (with the expected rule IDs), left all three clean items silent, and ranked worst-first.
- It prints a plain PASS scorecard and doubles as a CI regression guard: any future change that drops a finding, flags a clean item, or breaks the round-up fails it loudly.
- This is deliberately separate from the reviewer. The reviewer (5c step 3) runs at audit time with no answer key and judges fix faithfulness; the scorecard is a dev-time diff that does hold the answer key. Keeping them apart is what keeps the reviewer honest, since it cannot grade against a key it cannot see, and the scorecard trustworthy, since it is a diff and not a model opinion.

---

## 6. What we took from the two labs

**Lab A (Secure Agent Lifecycle / TDD):**
- AGENTS.md rules file = their CONTEXT.md "paved road." Already ours.
- Test-first discipline = our plant-the-problems-first method. Already ours.
- **Take:** Semgrep into the scanner toolbelt.
- **Take:** a small secret-scanning hook on our own repo. Hygiene, not a feature. The capstone rules warn in red against committing API keys, so our security project must never leak one. The inspector does not commit the sins it audits.
- **Leave:** STRIDE threat-modeling skill (we use the 7-pillar structure instead; name-drop STRIDE in the writeup only), and the full self-healing dev lifecycle (that secures their workshop, not our inspector).

**Lab B (Ambient Expense Agent):**
- **Take (most valuable):** the LLM-as-judge evaluation harness as the concrete model for our reviewer + scorecard (see 5d).
- **Take:** the tiered fast-track vs deep-review routing split (see section 4).
- **Defer to v2:** the input shield that catches "ignore previous instructions"-style injection. Our auditor reads untrusted code, so it needs a guard that treats scanned code as data, not instructions. Belongs in the AI-era pillar.
- **Back pocket:** this lab's project is a good real-world demo target for the video once our inspector works (it handles card data, takes untrusted input, calls tools).

---

## 7. Version 2 (deferred, AI-era pillar): NOT in scope now

Layered on once version 1 runs end to end:
- Unsafe AI-usage checks (exposed model endpoints, missing input/output guardrails, secrets/PII leaking into prompts).
- Over-broad agent permissions (the "Confused Deputy" problem).
- Invisible-character payload scan (zero-width Unicode / look-alike letters = repository poisoning). Rare, flashy, cheap, demoable.
- **The Vibe Diff:** for a risky finding, translate what the AI-written code actually does versus what it appears intended to do, in one plain sentence. This is the "AI misread the intent" idea, and it has a course name.
- Input shield / agent interceptor (we practice what we preach).

---

## 8. Explicitly out of scope (deliberately skipped)

- STRIDE as a second framework (using 7-pillar instead).
- Self-healing developer lifecycle (auto-fix-my-own-key loop, business-logic replay tests).
- Ambient plumbing: Pub/Sub event streams, FastAPI listener, base64 event intake. Our auditor runs when pointed at a repo.
- Approval / Reject UI (a report needs no mid-run human approval).
- A web frontend. The public GitHub repo is the project link.

---

## 9. Tooling and environment

- **google-agents-cli v0.5.0**, seven ADK skills registered globally (scaffold, adk-code, workflow, eval, observability, deploy, publish).
- **Windows 11.**
- **Where work happens:** ADK-specific work (scaffold, code, eval, deploy) in the Google-native cockpit (Antigravity / Gemini CLI), where the skills auto-fire. Claude (in chat) is the architect for design decisions, the custom MCP scanner layer, and the 30-point pitch deliverables.
- **Deploy:** `agents-cli deploy --project <ID> --region <region>` → Agent Runtime (Vertex AI Agent Engine) or Cloud Run. 5 to 10 minutes, returns a live endpoint URL. `--no-wait` and `--status` available. Observability via Cloud Trace.
- **Needed for deploy:** active Google Cloud project with billing, gcloud SDK, uv, Antigravity. (Confirm these are in place before the deploy step.)

---

## 10. Build order and method

1. Define the demo repo (planted problems written down first). Evaluation-driven: the test comes before the build.
2. Scaffold the project in the Google-native tooling. This checklist becomes the audit Skill's contents.
3. Build the cloud pillar end to end: the five checks via the MCP-wrapped scanners, then the three finishing steps. (Done, confirmed.)
4. Stand up the evaluation harness against the planted list. (Done: the model-free scorecard at `evals/scorecard.py`, confirmed PASS.)
5. Add the independent reviewer with swap-and-agree calibration (the adapted swap trick). (Done, confirmed on a live run.)
6. (Optional, cheap) Deploy to Agent Runtime for the video flex. (Optional, not yet done; not required for the three-concept minimum.)
7. Layer the AI-era pillar (version 2) only after version 1 runs.
8. Pitch deliverables: README + architecture diagram, 2,500-word writeup, 5-minute video, cover image. Submit a day or two early.

**Work split:** middle path. Claude scaffolds the boring plumbing and explains each piece; Ratul owns the design decisions and hand-builds the meaningful logic (the checking logic), and records and submits.

---

## 11. Pitch deliverables checklist (the 30 points)

- [x] README: problem, solution, architecture, setup instructions, architecture diagram.
- [x] Architecture diagram (also shown on screen in the video).
- [ ] Writeup, <= 2,500 words, track selected.
- [ ] YouTube video, <= 5 minutes: problem, why agents, architecture, demo, the build.
- [ ] Cover image.
- [ ] Public project link (GitHub repo, public, with setup steps).
- [ ] Final scrub: no API keys or passwords anywhere in the code.

---

## 12. The hero, and the one risk

**The hero of the video and README** must be the real-tooling-plus-independent-verification layer: findings come from actual scanners, and a calibrated second agent checks them. Not a footnote. It is the moat.

**The risk:** "AI security scanner" is an on-trend theme others will also pick. Most will ship an LLM that hand-waves its findings. Ours runs real tools and verifies the results. That difference has to be visible, loud, and early.

---

## 13. Guardrail (sprint discipline)

The capstone lives in the deep-work block (mornings, plus evenings when in flow). The daily job-search outreach still comes first every morning, no exceptions. Finish a day or two before July 6. This project earns its place because it produces a credential and a demoable, governed agent that feed the visibility goal. The moment it starts crowding out outreach, it has become avoidance.
