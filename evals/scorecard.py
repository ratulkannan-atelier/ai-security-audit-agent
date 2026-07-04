import asyncio
import json
import os
from typing import Any

import yaml

# Enforce model-free mode programmatically across all execution paths
os.environ["INTEGRATION_TEST"] = "TRUE"
os.environ["FORCE_LIVE_REVIEW"] = "FALSE"
os.environ["FORCE_LIVE_REVIEW_SMOKE"] = "FALSE"

from google.adk.models.llm_request import LlmRequest
from google.genai import types

from app.agent import run_inspector_pipeline


class MockEvent:
    def __init__(self, author: str, text: str):
        self.author = author
        self.content = types.Content(
            role="user", parts=[types.Part.from_text(text=text)]
        )


class MockSession:
    def __init__(self, events: list[MockEvent]):
        self.events = events


class MockContext:
    def __init__(self, events: list[MockEvent], state: dict[str, Any] | None = None):
        self.session = MockSession(events)
        self.state = state if state is not None else {}


def run_scorecard() -> dict[str, Any]:
    # 1. Load ground truth expected findings
    yaml_path = os.path.join("evals", "expected_findings.yaml")
    with open(yaml_path, encoding="utf-8") as f:
        answer_key = yaml.safe_load(f)

    # 2. Run real inspector pipeline deterministically
    events = [MockEvent("user", "Audit demo_repo")]
    ctx = MockContext(events)
    llm_request = LlmRequest(model="gemini-3.5-flash", contents=[])

    asyncio.run(run_inspector_pipeline(ctx, llm_request))

    inspector_findings = ctx.state.get("inspector_findings", [])

    # 3. Perform Check 1: Found five
    must_fire = answer_key["must_fire"]

    missing_categories = []
    partial_misses = []
    expected_count = len(must_fire)
    found_count = 0

    for item in must_fire:
        cat = item["problem"]
        matching_finding = next(
            (f for f in inspector_findings if f["category"] == cat), None
        )
        if not matching_finding:
            missing_categories.append(cat)
            continue

        # Check subset of rules
        expected_rules = set()
        if "rules" in item:
            expected_rules = set(item["rules"])
        elif "finding" in item and "cve" in item["finding"]:
            expected_rules = {item["finding"]["cve"]}

        actual_rules = set(matching_finding.get("rule_ids", []))
        if not expected_rules.issubset(actual_rules):
            partial_misses.append(
                f"{cat} (expected rules: {expected_rules}, got: {actual_rules})"
            )
        else:
            found_count += 1

    found_results = {
        "expected": expected_count,
        "found": found_count,
        "missing": missing_categories,
        "partial": partial_misses,
    }

    # 4. Perform Check 2: Silence check (clean items stay silent)
    silence_violations = []

    # Map expected categories to expected rules to prevent unexpected checks from passing silently
    allowed_rules = {}
    for item in must_fire:
        cat = item["problem"]
        if "rules" in item:
            allowed_rules[cat] = set(item["rules"])
        elif "finding" in item and "cve" in item["finding"]:
            allowed_rules[cat] = {item["finding"]["cve"]}

    for f in inspector_findings:
        cat = f["category"]
        # Backstop check: unexpected categories
        if cat not in allowed_rules:
            silence_violations.append(f"Unexpected category fired: {cat}")
            continue

        # Backstop check: unexpected rules in category
        for rule_id in f.get("rule_ids", []):
            if rule_id not in allowed_rules[cat]:
                silence_violations.append(
                    f"Unexpected rule_id '{rule_id}' fired under category '{cat}'"
                )

        # Check file locations
        for loc in f.get("locations", []):
            file_path = loc.get("file") or ""
            if "scoped_policy" in file_path:
                silence_violations.append(
                    f"Clean resource scoped_policy found in location file: {file_path}"
                )
            if "clean_private_encrypted_bucket" in file_path:
                silence_violations.append(
                    f"Clean bucket clean_private_encrypted_bucket found in location file: {file_path}"
                )

        # Check member cards' raw contents
        for card in f.get("member_cards", []):
            raw_val = card.get("raw") or ""
            raw_str = json.dumps(raw_val) if isinstance(raw_val, dict) else str(raw_val)

            # Substring match checkov resources
            if "aws_iam_policy.scoped_policy" in raw_str:
                silence_violations.append(
                    "Clean resource aws_iam_policy.scoped_policy was flagged in card raw"
                )
            if "aws_s3_bucket.clean_private_encrypted_bucket" in raw_str:
                silence_violations.append(
                    "Clean resource aws_s3_bucket.clean_private_encrypted_bucket was flagged in card raw"
                )

            # Whole-word package token match for 'six' (exact match on PkgName)
            if card.get("source") == "trivy" and isinstance(raw_val, dict):
                pkg_name = raw_val.get("PkgName")
                if pkg_name == "six":
                    silence_violations.append(
                        "Clean dependency package 'six' was flagged in trivy raw"
                    )

    silence_results = {
        "expected_silent": len(answer_key["must_stay_silent"]),
        "violations": silence_violations,
        "resource_field_used": "FindingCard.raw['resource'] for checkov / FindingCard.raw['PkgName'] for trivy",
    }

    # 5. Perform Check 3: Worst-first ranking
    bands_ok = True
    order_ok = True
    ranking_notes = []

    # Verify severity bands match YAML exactly (strict title-case)
    for f in inspector_findings:
        cat = f["category"]
        expected_item = next(
            (item for item in must_fire if item["problem"] == cat), None
        )
        if expected_item:
            expected_band = expected_item["severity"]
            actual_band = f["severity_band"]
            if actual_band != expected_band:
                bands_ok = False
                ranking_notes.append(
                    f"Severity band mismatch for {cat}: expected '{expected_band}' (exact title-case), got '{actual_band}'"
                )

    # Verify descending ordering of severity_rank (non-increasing)
    for i in range(1, len(inspector_findings)):
        prev_rank = inspector_findings[i - 1]["severity_rank"]
        curr_rank = inspector_findings[i]["severity_rank"]
        if prev_rank < curr_rank:
            order_ok = False
            ranking_notes.append(
                f"Worst-first ordering violation at index {i}: "
                f"'{inspector_findings[i - 1]['category']}' ({prev_rank}) sorted below "
                f"'{inspector_findings[i]['category']}' ({curr_rank})"
            )

    ranking_results = {
        "bands_ok": bands_ok,
        "order_ok": order_ok,
        "notes": ranking_notes,
    }

    passed = (
        found_count == expected_count
        and len(missing_categories) == 0
        and len(partial_misses) == 0
        and len(silence_violations) == 0
        and bands_ok
        and order_ok
    )

    return {
        "found": found_results,
        "silence": silence_results,
        "ranking": ranking_results,
        "passed": passed,
    }


def print_scorecard():
    print("Running Scorecard Evaluation Harness...")
    res = run_scorecard()

    found_ok = res["found"]["found"]
    found_total = res["found"]["expected"]
    silence_ok = res["silence"]["expected_silent"] - len(res["silence"]["violations"])
    silence_total = res["silence"]["expected_silent"]
    ranking_ok = (
        "OK" if (res["ranking"]["bands_ok"] and res["ranking"]["order_ok"]) else "FAIL"
    )

    print("\nSecurity Audit Scorecard (demo_repo, real scanners, no model)")
    print(f"  Planted problems found : {found_ok} / {found_total}")
    print(f"  Clean items silent     : {silence_ok} / {silence_total}")
    print(f"  Worst-first ranking    : {ranking_ok}")
    print(f"  RESULT                 : {'PASS' if res['passed'] else 'FAIL'}")

    if not res["passed"]:
        print("\n--- VIOLATION DETAILS ---")
        if res["found"]["missing"]:
            print(f"  Missing Categories: {res['found']['missing']}")
        if res["found"]["partial"]:
            print(f"  Partial Misses: {res['found']['partial']}")
        if res["silence"]["violations"]:
            print("  Silence Violations:")
            for v in res["silence"]["violations"]:
                print(f"    - {v}")
        if res["ranking"]["notes"]:
            print("  Ranking Violations:")
            for n in res["ranking"]["notes"]:
                print(f"    - {n}")
        print("-------------------------")


if __name__ == "__main__":
    print_scorecard()
