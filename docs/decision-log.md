# Decision and Field Log

**Living doc, append-only.** Add entries in order, with dates. Do not rewrite history; if a decision is reversed, add a new entry that supersedes the old one.
Last updated: 2 July 2026.

---

## Decisions and trades

Each entry is the choice, what it costs, and why we accepted that cost.

**D1. Real scanners, not model guessing.**
Cost: less apparent magic, more plumbing to wire up three CLI tools. Why: in a security context, findings have to be reproducible and defensible. A model that "spots" issues will also invent them. Deterministic tools do not.

**D2. Two agents: inspector plus an independent reviewer.**
Cost: more orchestration and more tokens per run. Why: a single pass tends to rationalize its own output. An independent reviewer that re-checks each finding catches false positives the first pass talked itself into.

**D3. Deterministic fast-track, model only for judgment calls.**
Cost: routing complexity. Why: clear-cut findings from a scanner should not cost a model call or risk a model error. The model is reserved for genuine judgment, not for restating what a tool already proved.

**D4. Test-first: build the broken fixture and its scorecard before any checks.**
Cost: upfront work before anything "real" is built. Why: without independent ground truth, there is no way to know the finder actually finds. The fixture is that ground truth.

**D5. Curated eleven-check checkov scope, not raw checkov.**
Cost: we now maintain a check list. Why: raw checkov is noisy (about thirty-eight findings on our small fixture, including several on resources that are supposed to be clean). Scoping to the eleven IDs that map to our five problems keeps the clean items silent, and that scoped list doubles as the Skill's definition of what we check.

**D6. Answer key lives outside the scan scope.**
Cost: a slightly awkward file layout. Why: if the expected-findings file sits inside the scanned folder, the inspector can read its own answers and the evaluation is meaningless.

**D7. Version 1 is cloud-only.**
Cost: a narrower demo. Why: thirteen days. One complete, verified pillar beats two unfinished ones.

---

## Incidents: what broke and how it was fixed

**I1. checkov noise would have failed the clean-items test.**
Run raw, checkov flagged about thirty-eight items, including five on the deliberately clean bucket (missing versioning, logging, replication, lifecycle, event notifications). Treating every failed check as a finding would mean the clean items are not silent, breaking the reviewer test before any agent existed. Fix: scope checkov to the eleven IDs that map to our five problems. Verified live: all five fire, both clean items stay silent.

**I2. An assumed check ID was dead.**
We expected the S3 encryption check to be `CKV_AWS_19`. In checkov 3.3.6 it does not fire; the live check is `CKV_AWS_145`. Fix: use `CKV_AWS_145`. Lesson: never hard-code a check ID from memory.

**I3. gitleaks skipped valid-looking AWS keys.**
gitleaks 8.30.1 reported "no leaks found," which meant Problem 1, our highest-severity item, was invisible. Root cause: the real AWS rule body is base32, meaning letters A to Z and digits 2 to 7 only. Our fake keys contained 0, 1, 8, and 9, so they never matched. Fix: regenerate the keys using base32 characters only, verified against the tool's real config and its entropy threshold. This also made the keys more realistic, since real AWS keys are base32.

**I4. Self-inflicted: a shortcut check gave a false green.**
Earlier we validated the keys against an assumed pattern (`[A-Z0-9]`) instead of the tool's actual rule (`[A-Z2-7]`), which passed the bad keys. Fix: read the real v8.30.1 config and check against that. Lesson: verify against the tool's real configuration, not a remembered approximation of it.

**I5. Severity mismatch.**
We expected the vulnerable PyYAML pin at Medium to High. trivy rates it CRITICAL. Fix: the scorecard records the tool's severity, not our estimate.

**Cross-cutting lesson.** Three of these five incidents were tool-behavior drift or assumption gaps that only surfaced by running the live tool. Verifying against real current tools, rather than assumed behavior, is the core discipline of this project.

---

## Session log

**Session 1 (1 July 2026).** Scoped the project. Designed and built the `demo_repo/` fixture (five planted problems, three clean items). Ran all three scanners live and confirmed checkov and trivy behave as needed. Found and diagnosed the gitleaks base32 issue and prepared the key fix. Established these three living docs.
Open items: re-run gitleaks to confirm the corrected keys fire; write `evals/expected_findings.md` using the real check IDs and severities.

**Session 2 (1 July 2026).** Both Session 1 open items closed. The base32 key fix landed and gitleaks 8.30.1 now reports both AWS keys under `aws-access-token` (entropy 4.02 and 3.45), so Problem 1 is detectable. That completes the fixture: all five planted problems fire and all three clean items stay silent, every result traced to a real tool run. Wrote `evals/expected_findings.md` as the answer key, built from actual tool output, kept outside the scan scope.
Open items: wrap the three verified scanner invocations behind the custom MCP layer; handle the pre-commit allowlist for `demo_repo/` at commit time without letting it blind the audit scan.

**Session 3 (1 July 2026).** Built the local MCP scanner server (`mcp_server/server.py`), three tools: `scan_secrets`, `scan_cloud_config`, `scan_dependencies`. Each runs the exact verified command in JSON mode and returns uniform finding cards plus run metadata. The two hard rules are load-bearing in code: severity stays null for gitleaks and checkov and carries through from trivy only; missing or unparseable output raises. Verified with unmocked tests that run the real tools against `demo_repo/` and assert presence-and-silence. Confirmed the tests are genuinely live by renaming the gitleaks binary and watching the secrets test fail loud, then pass again once restored. This run also served as the live confirmation of gitleaks and trivy JSON output that could not be run in the design sandbox.

D8. Scanner layer kept separate from agent code (`mcp_server/`, not `app/`). Why: the hands are their own component with their own tests; mixing them into the agent blurs the boundary the reviewer and inspector will sit above.

Hardening backlog (recorded, not blocking):
- gitleaks fail-loud has one narrow soft spot: if gitleaks runs successfully but writes no report file, the hand returns an empty list rather than raising. Confirm whether 8.30.1 always writes the file (empty array on no findings); if so, treat a missing file as an anomaly and raise.
- The secrets test asserts `line == 4`, which is the same brittleness removed from the trivy count test. Assert file plus rule_id; drop the exact line.
- The hands use `shell=True` with the path interpolated into the command string. Paths are controlled, so not a demo risk, but passing args as a list without a shell is the clean hardening for a security tool.
- Answer key documents `checkov -d ...` while the hand runs it via `uv tool run --from checkov checkov ... -o json --compact --quiet`. Same checks and findings, different launcher. Add a one-line note in the answer key so they do not look divergent.

Open items: design and build the inspector agent (the first piece that reasons about findings: grouping, severity assignment where the tool gave none, worst-first ranking, a suggested fix per finding); handle the pre-commit allowlist for `demo_repo/` at commit time.

**Session 4 (1 July 2026).** Closed the four hardening items from Session 3, each confirmed by a real run.
- gitleaks fail-loud hole fixed by keying on exit code, not the report file: exit 0 returns empty (clean), exit 1 requires a present, non-empty, parseable, non-empty report or it raises, other codes raise. Both branches demonstrated: scanning a secret-free folder returned empty on exit 0 without raising; the renamed binary raised a clear error.
- Secrets test no longer asserts `line == 4`; it matches on file plus rule_id, so it survives the fixture gaining a line.
- All scanner and version calls moved from `shell=True` with interpolated strings to `shell=False` with argument lists, removing the shell injection surface. Added FileNotFoundError handling so a missing tool fails loud in every hand.
- Answer key now notes that the checkov hand runs the same checks via `uv tool run --from checkov checkov ... -o json --compact --quiet`, so the documented and real commands do not look divergent.
Tests still pass live (3 passed, ~8s). The scanner layer is now finished and hardened.

Open items: design and build the inspector agent; handle the pre-commit allowlist for `demo_repo/` at commit time.

**Session 5 (2 July 2026).** Settled the inspector's two design decisions before any code.

D9. Deterministic/model line (Option B). Grouping, severity assignment, and worst-first ranking are deterministic config and code, each traceable to a real tool run. The model's only job in the inspector is one plain-language remediation sentence per problem, grounded in the finding card and never given the answer key; the reviewer will check each fix is faithful. Cost: one model call per problem and a small phrasing-slop surface. Why: keeps the anti-slop rule hard where it matters (findings and severity stay deterministic) while still giving the inspector one real reasoning step.

D10. Shared severity scale. Five bands: Critical 4 > High 3 > Medium 2 > Low 1 > Unknown 0. trivy passes through its emitted band (source "tool"); gitleaks and checkov bands are assigned from a curated category map (source "assigned"). Every finding carries its source tag, so the report distinguishes "Critical (from trivy)" from "Critical (assigned)."

D11. Round up on ambiguity. Any category whose real-world severity spans bands resolves to the higher band, because under-calling severity is the dangerous error in a security context. First application: public_exposure, "High to Critical" in the answer key, resolves to Critical on the sortable scale. The answer key keeps "High to Critical" as the human description; doc-sync note, same as the checkov-launcher note.

Grouping rule: by check/rule id to category, never by resource. The public_unencrypted_bucket carries both public_exposure (P3) and missing_encryption (P4) findings, which must stay separate problems.

Wrote the inspector build spec for Antigravity (grouping map, severity tables, fixed pipeline order, model-step guardrails, output schema, and a test-first spec built against the answer key).

Open items: build the inspector per spec and confirm the tiers on a real run (not yet resolved); handle the pre-commit allowlist for demo_repo at commit time.

**Session 6 (3 July 2026).** Inspector built, and D9 to D11 confirmed by real runs.

Built the inspector as a deterministic pipeline in a short-circuiting before_model_callback: it calls the three real scanner hands, maps each card to a category (fail loud on any unmapped id, as a drift canary), groups by category never by resource, assigns severity (trivy passes through as "tool", checkov and gitleaks assigned from the category map as "assigned", public_exposure rounded up to Critical), ranks worst-first, then makes one bounded Gemini call per record to write suggested_fix. The model has no authority over tool order, grouping, severity, or ranking. Records are written to session state under "inspector_findings" as .model_dump() dicts.

Confirmed green:
- Deterministic offline test: real unmocked scanners against demo_repo, 5 records, exact bands and sources (including vulnerable_dependency Critical/tool), worst-first order, silence on the three clean items. No credentials, no model call. This is the default CI test and the tool-drift canary.
- Live smoke test (one real model call, FORCE_LIVE_MODEL_SMOKE=TRUE): produced a faithful remediation for the exposed_secrets record ("Revoke the exposed AWS access keys immediately, remove the hardcoded credentials from ... variables.tf and ... config.py, and retrieve them dynamically at runtime using environment variables or a secrets manager"). Grounded in the finding card, correct action order, no injection from scanned content. D9 exercised for real.

Incidents and decisions this session:
- model=None 404: the first live attempts failed 404 because the LlmRequest carried no model. Only a live run surfaced it. Fixed at app/agent.py L260 by passing model=shared_model.model.
- Model version pinned. Changed from the gemini-flash-latest alias to explicit gemini-3.5-flash, applying the same version-pin discipline used for gitleaks 8.30.1, checkov 3.3.6, trivy 0.71.2. A moving -latest alias can shift results and, per Google's docs, can point at experimental endpoints with tighter limits.
- Honest fallback. A model failure originally substituted a static sentence that read like real advice. Corrected so a failure is visible: "[fix generation unavailable: model call failed]" on model error, "[remediation fix skipped in test mode]" on test-mode skip. Scanner fail-loud rule applied to the fix field.
- Test split. Deterministic offline test (no credentials) plus gated live tests. The full live test makes five calls; a one-call smoke test proves real generation for a single request, to conserve the free-tier 20/day quota. The live smoke assertion rejects both fallback markers, so it can only pass on a real sentence.

Quota note: free tier is 20 requests/day/model. Enabling billing before the demo removes the retry-backoff stall (the smoke run took ~4 min on near-empty quota).

Open items: build the reviewer agent (next piece); handle the pre-commit allowlist for demo_repo at commit time.

**Session 7 (3 July 2026).** Designed the reviewer agent end to end before any
code, same rhythm as the inspector. Five decisions settled (D12 to D16). Wrote the
reviewer test-first build spec for Antigravity. Nothing run-confirmed yet: these
are design decisions, marked resolved only after a real run.

**D12. Reviewer is the runtime reviewer only; the scorecard is a separate thing.**
The docs blurred two jobs. Job one is the runtime reviewer that ships: it runs on
any repo, has no answer key, and judges each finding's fix on its own merits. Job
two is the evaluation scorecard: it runs only against demo_repo, does have the
answer key, and grades the whole run (found five, left three silent, ordered
right) as a deterministic diff. We keep them separate and let them share one
reviewer core. Cost: the runtime reviewer cannot lean on a known key, which is
harder. Why: the moment the reviewer holds the answer key it stops being
independent, and grading against a known key is a diff, not a model's job (keeps
D6 intact, the key stays outside anything the agents read).

**D13. Reviewer model scope is narrow.** Findings, categories, severity, and
ranking are deterministic and traced to real tool runs, so the reviewer's model
never touches them; overruling a real tool hit would reintroduce the guessing D1
bans. The one thing the inspector's model wrote freely is the suggested_fix, so
that is the one thing the reviewer's model judges (faithfulness and safety). The
old "kill false positives" language was written for an LLM-scanner world we left;
finding integrity is handled instead by deterministic pre-checks. Cost: a smaller
reviewer remit. Why: the fix is the only ungrounded, model-written field, so it is
exactly the field that most needs a second set of eyes.

**D14. Same model, adversarial framing, swap-and-agree order robustness,
calibration anchored by a planted bad fix.** Reviewer stays on gemini-3.5-flash
(no second model three days from deadline; free-tier and pinning discipline hold).
Independence comes from framing, not a different model: the reviewer never sees
the answer key, and its prompt forces it to argue the fix fails before it may bless
it (counter to same-model self-preference, which we name in the writeup). The
course's swap trick swaps a reference against an actual; we have no reference fix,
so we swap the two things we do have, the finding and the fix, run the judgment
both ways, and trust only verdicts that survive the swap; a flip becomes
low_confidence for a human. Calibration to human rating (the course's other
non-negotiable) is anchored by a deliberately bad fix: catching the good fixes
proves nothing, catching the planted bad one is what proves the reviewer. Cost:
the faithfulness call doubles (two orders). Why: without the swap and the planted
bad fix, a rubber stamp is indistinguishable from a real reviewer (the same trap
as the silently stubbed model call).

**D15. reviewer_findings overlay, joined on category.** The reviewer writes a new
session-state key, reviewer_findings, parallel to inspector_findings, and never
writes back into the inspector's records, so the two agents' outputs stay
physically separate. Join is on category, which is already unique because the
inspector groups by category and never by resource, so the inspector needs no
change. Six verdict values: three real (faithful, unfaithful, low_confidence) and
three honest non-judgments (no_fix_to_review, review_error,
review_skipped_test_mode), each keeping a non-result visible rather than disguised
as advice, the same fail-loud rule the inspector's fix field follows. Both swap
verdicts are kept in the record for audit and demo. A reviewer_summary roll-up
holds the counts and whether the list was still worst-first.

**D16. Reviewer is advisory; unfaithful fixes are quarantined and delegated to a
human.** The reviewer has zero authority over findings, severity, category, or
ranking. Its judgment bites in exactly one place: a fix it stably judged
unfaithful is withheld from the user-facing report behind a visible marker that
sends it to human review, while the finding itself still shows loudly with its
severity and rank. The raw fix stays in inspector_findings for the audit trail;
quarantine is a presentation choice, not a deletion. Chosen over showing the bad
fix with a warning label, by the same round-up asymmetry as D11: a bad fix that
looks like advice is the dangerous error (a user feels fixed but is still
exposed), and withholding it costs almost nothing because the finding still
shouts. The reviewer does not author a replacement fix: that creates an unchecked
model sentence with no reviewer behind it, and an author grading its own work is
the exact trap the two-agent split (D2) exists to avoid. Auto-repair stays v2
(PROJECT_CONTEXT section 8, AGENTS.md).

Parked (optional, after the reviewer runs): a single run-level model call that
writes a plain-language executive summary of the audit for the business track. One
call, grounded in the final findings, touches no authority boundary.

Open items: build the reviewer per spec and confirm on a real run (the planted bad
fix R2 caught as unfaithful surviving the swap, the real fix R1 cleared as
faithful, R3 routed to no_fix_to_review with no model call); then the scorecard
(job two) as a deterministic diff against the answer key; handle the pre-commit
allowlist for demo_repo at commit time.

**Session 8 (3 July 2026).** Built the reviewer agent to the Session 7 spec and
confirmed it end to end on real runs. Enabled billing on the Gemini project (paid
Tier 1), removing the free-tier wall. D12 to D16 move from designed to confirmed.
One parser incident found and fixed. The reviewer is now complete.

**Build.** Implemented as a second deterministic pipeline in `app/agent.py` that
reads `inspector_findings` (dicts via `model_dump`) and writes a
`reviewer_findings` overlay plus a `reviewer_summary` roll-up, per spec.
Deterministic pre-checks (required fields including `locations` and
`member_cards`, category and severity-band drift canaries that raise, worst-first
soft check by `severity_rank` tier only), fallback-marker routing to
`no_fix_to_review` with no model call, the swap-and-agree faithfulness call
(gemini-3.5-flash, temperature 0, adversarial framing, scanned data fenced as
untrusted), and the deterministic quarantine composition. Fixtures in
`evals/reviewer_fixtures.json` (R1 the genuine Session 6 fix, R2 the planted bad
comment fix, R3 a fallback marker), with expected verdicts held in a field the
agent never loads and the file kept outside the scan scope.

**Confirmed by real runs.**
- Offline deterministic test green in default CI (no credentials, no model), with
  the inspector's Session 6 tests still passing in the same suite, so wiring the
  reviewer in did not disturb the confirmed inspector.
- Full live test (`FORCE_LIVE_REVIEW`) over R1 and R2:
  R1 `faithful` (finding-first `faithful`, fix-first `faithful`);
  R2 `unfaithful` (finding-first `unfaithful`, fix-first `unfaithful`). Both swaps
  agree on both records. Two-sided proof: the reviewer clears a genuine fix and
  catches a planted bad one, so it is neither a rubber stamp nor an over-rejecter.

**D14 confirmed.** Swap-and-agree order robustness and the planted-bad-fix
calibration hold on real output. R1's reason shows the adversarial framing is
tuned right, not too hot: it stated the strongest case against the fix (high-level
instruction, relies on the developer, could cause config errors) and still
concluded faithful for the correct reason. The framing counters leniency without
tipping a genuine fix into a false unfaithful verdict.

**D16 confirmed.** Advisory quarantine composition works: faithful fixes shown
with a reviewed tag, the planted unfaithful fix withheld behind the human-review
marker, the inspector's findings left untouched.

**Incident (parser, found and fixed).** The first full live run failed: R1's model
reply came wrapped in markdown code fences, the strict JSON parse threw
`JSONDecodeError`, and the record correctly fell to `review_error` (fail-loud
held, no disguised pass). Fix: an `extract_json` step that pulls the last balanced
JSON object before parsing; an unparseable reply still returns `review_error`,
never a guessed verdict. Learning: the one-case smoke (R2 only) could not have
caught this, because R1 is what triggered the fenced-output path. Catching a bad
fix and clearing a good one need separate live coverage; a one-sided smoke can
hide a real bug.

**Infra.** Enabled billing on the Gemini project, moving it to paid Tier 1. This
removes the free-tier 20-per-day wall and the retry stalls that were costing
minutes per run and blocking back-to-back live tests. Note: enabling billing ends
the free tier on that project, so calls now meter from the first token; Flash
calls are small and Tier 1 carries a monthly spend cap, so live iteration is cheap
and bounded.

**Open items.**
- Scorecard (job two): the deterministic diff against the answer key (found five,
  left three silent, ordered worst-first), the eval-harness half of the Step 1
  split (D12). Not yet built.
- Optional executive summary: a single run-level model call summarizing the audit
  for the business track. Parked since Session 7; the main pieces are now done, so
  it is eligible whenever chosen.
- Trim the 12-second inter-call sleep before recording the video; it was a
  free-tier throttle and is not needed on paid Tier 1 (the confirmed full run took
  about 9.5 minutes, mostly that sleep plus model latency).
- Pre-commit allowlist for `demo_repo` at commit time, still open.
- Pitch deliverables (writeup, video), 30 points, due 6 July.

**Session 9 (3 July 2026).** Built and confirmed the scorecard (job two), the
model-free evaluation harness. This closes the last build item: both agents and
the scorecard are now complete and confirmed on real runs. No new decisions; this
realizes the job-two half of D12.

**Build.** Promoted the provisional YAML block in `evals/expected_findings.md` into
a canonical `evals/expected_findings.yaml`; the prose file now points to it. P3's
severity resolved to a single title-case `Critical` per the D11 round-up, and all
five expected bands aligned to the inspector's real assignments. Added
`evals/scorecard.py`: it forces `INTEGRATION_TEST=TRUE`, runs the real inspector
deterministic pipeline against `demo_repo` with no model call, and diffs
`inspector_findings` against the YAML on three checks (found five with expected
rule_ids as a subset, three clean items silent, worst-first ranking by band and by
non-increasing severity_rank). Two surfaces from one core: a pytest regression
guard (`tests/integration/test_scorecard.py`) and a runnable
(`python -m evals.scorecard`) that prints the human-readable dashboard.

**Confirmed by real runs.**
- Pytest guard green with zero model calls; full suite 10 passed, 4 skipped, so
  the inspector and reviewer tests remain intact alongside the new one.
- CLI dashboard against `demo_repo` (real scanners, no model):
  5/5 planted problems found, 3/3 clean items silent, worst-first ranking OK,
  RESULT PASS.

**Silence check (the part worth recording).** Graded at resource granularity
against fields confirmed to exist on the serialized findings, not guessed ones:
clean resource names (`aws_iam_policy.scoped_policy`,
`aws_s3_bucket.clean_private_encrypted_bucket`) matched inside `FindingCard.raw`
and file locations, and the trivy package matched exactly via `raw["PkgName"]`.
The plan asserted a structured `location["resource"]`/`location["package"]` field
three times without evidence; the inspector only ever uses `file` and `line` on a
Location, so that field would have matched nothing and made the silence check pass
vacuously. Switching to `raw`, which the inspector already reads via
`[c.raw for c in r.member_cards]`, made the check actually fire. Same lesson as
before: a guessed field on a green test is the failure mode, and the fix is to
match only against fields verified in real output.

**Model-free enforcement.** The scorecard sets `INTEGRATION_TEST=TRUE` at entry so
the inspector takes its skip-the-model branch on both surfaces. Without this the
CLI run (not under pytest) would have made five real, now-billed model calls; with
it, the harness costs zero quota whether run as a test or from the command line.

**Open items.**
- Pitch deliverables (writeup, video, README, cover image), 30 + 20 points, due
  6 July. This is the remaining substantial work.
- Update `PROJECT_CONTEXT.md`: header still says Session 6 / reviewer-next, and
  5c step 3 plus 5d still describe the old blurred reviewer. Reconcile before
  writing the pitch from it.
- Optional, only if time: the executive summary model call, the deploy flex, the
  audit Skill packaging, trimming the 12-second inter-call sleep for a faster
  video, and the pre-commit allowlist for `demo_repo`.
- Three-concept minimum is already cleared by the multi-agent system, the MCP
  server, and the security theme, all built and confirmed; deploy and Skill are
  bonus, not required.

**Session 10 (4 July 2026).** README quickstart section verified against a real
clean-checkout run (prerequisites, `uv venv`/`uv sync`, both env vars, the audit
command, and the scorecard command), all output pasted verbatim rather than
transcribed from memory. Confirmed: 5/5 found, 3/3 silent, worst-first OK, PASS,
matching the Session 9 scorecard result exactly.

**Known cosmetic note, not a fix.** The inspector's rendered report shows
inconsistent location paths across categories: exposed secrets shows the full
path (`demo_repo/terraform/variables.tf`), while public exposure, over-permissioned
access, and missing encryption show a bare filename (`main.tf`) with no folder
prefix, and several findings cite `main.tf` without disambiguating which of the
file's several resources a given line belongs to. This is truthful raw output,
not a wrong finding, so it is not a defect in the fail-loud sense. Parked as a
possible post-submission normalization pass, not blocking the README or the
submission.

**Deploy confirmed not done.** The real `agents-cli deploy` command fails on
missing GCP credentials. Only a dry run against a mock project succeeds, which
provisions nothing. `deployment/` in the repo is Terraform scaffolding, not a
working deploy. README and concept table keep deploy out accordingly.