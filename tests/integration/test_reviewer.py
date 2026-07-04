import asyncio
import json
import os

import pytest

from app.agent import compose_final_report, run_reviewer_pipeline


class MockContext:
    def __init__(self, state):
        self.state = state


def load_fixtures():
    fixtures_path = os.path.join("evals", "reviewer_fixtures.json")
    with open(fixtures_path) as f:
        return json.load(f)


def test_reviewer_deterministic():
    """
    Deterministic offline test verifying the reviewer's pre-check validation rules,
    sorting violations, fallback routing, and report composition quarantine logic.
    No credentials or live model calls are executed.
    """
    fixtures = load_fixtures()

    # 1. Test well-formed finding (R1 in test mode should skip model call)
    ctx_r1 = MockContext({"inspector_findings": fixtures["r1"]})
    findings, summary = asyncio.run(run_reviewer_pipeline(ctx_r1))
    assert len(findings) == 1
    assert findings[0]["structural_ok"] is True
    assert findings[0]["verdict"] == "review_skipped_test_mode"
    assert summary["review_skipped_test_mode"] == 1
    assert summary["ranking_ok"] is True

    # 2. Test fallback routing (R3 has fallback marker)
    ctx_r3 = MockContext({"inspector_findings": fixtures["r3"]})
    findings, summary = asyncio.run(run_reviewer_pipeline(ctx_r3))
    assert len(findings) == 1
    assert findings[0]["verdict"] == "no_fix_to_review"
    assert summary["no_fix_to_review"] == 1

    # 3. Test category drift canary (must raise ValueError)
    bad_cat = json.loads(json.dumps(fixtures["r1"]))
    bad_cat[0]["category"] = "invalid_category"
    ctx_bad_cat = MockContext({"inspector_findings": bad_cat})
    with pytest.raises(ValueError, match="Unknown finding category"):
        asyncio.run(run_reviewer_pipeline(ctx_bad_cat))

    # 4. Test severity band drift canary (must raise ValueError)
    bad_sev = json.loads(json.dumps(fixtures["r1"]))
    bad_sev[0]["severity_band"] = "INVALID_SEVERITY"
    ctx_bad_sev = MockContext({"inspector_findings": bad_sev})
    with pytest.raises(ValueError, match="Unknown severity band"):
        asyncio.run(run_reviewer_pipeline(ctx_bad_sev))

    # 5. Test required field missing (must raise KeyError)
    bad_fields = json.loads(json.dumps(fixtures["r1"]))
    del bad_fields[0]["locations"]
    ctx_bad_fields = MockContext({"inspector_findings": bad_fields})
    with pytest.raises(KeyError, match="Missing required fields"):
        asyncio.run(run_reviewer_pipeline(ctx_bad_fields))

    # 6. Test sorting check violation (soft fail)
    misordered = [
        {
            "category": "missing_encryption",
            "severity_band": "Medium",
            "severity_rank": 2,
            "severity_source": "assigned",
            "rule_ids": ["CKV_AWS_16"],
            "locations": [],
            "member_cards": [],
            "suggested_fix": "Fix encryption",
        },
        {
            "category": "exposed_secrets",
            "severity_band": "Critical",
            "severity_rank": 4,
            "severity_source": "assigned",
            "rule_ids": ["aws-access-token"],
            "locations": [],
            "member_cards": [],
            "suggested_fix": "Revoke keys",
        },
    ]
    ctx_misordered = MockContext({"inspector_findings": misordered})
    findings, summary = asyncio.run(run_reviewer_pipeline(ctx_misordered))
    assert summary["ranking_ok"] is False
    # Second finding violates the non-increasing order
    assert findings[0]["structural_ok"] is True
    assert findings[1]["structural_ok"] is False
    assert "Record violates worst-first ordering" in findings[1]["structural_notes"]

    # 7. Test report composition quarantine logic
    inspector_findings = [
        {
            "category": "exposed_secrets",
            "severity_band": "Critical",
            "severity_rank": 4,
            "severity_source": "assigned",
            "suggested_fix": "Fix 1",
            "rule_ids": ["aws-access-token"],
            "locations": [{"file": "config.py", "line": 4}],
        },
        {
            "category": "over_permissioned_access",
            "severity_band": "High",
            "severity_rank": 3,
            "severity_source": "assigned",
            "suggested_fix": "Fix 2",
            "rule_ids": ["CKV_AWS_62"],
            "locations": [{"file": "iam.tf", "line": 10}],
        },
        {
            "category": "missing_encryption",
            "severity_band": "Medium",
            "severity_rank": 2,
            "severity_source": "assigned",
            "suggested_fix": "Fix 3",
            "rule_ids": ["CKV_AWS_16"],
            "locations": [{"file": "main.tf", "line": 12}],
        },
    ]

    reviewer_findings = [
        {
            "category": "exposed_secrets",
            "verdict": "faithful",
        },
        {
            "category": "over_permissioned_access",
            "verdict": "unfaithful",
        },
        {
            "category": "missing_encryption",
            "verdict": "low_confidence",
        },
    ]

    report = compose_final_report(inspector_findings, reviewer_findings)
    # Check faithful fix
    assert "Fix 1 (reviewed: faithful)" in report
    # Check unfaithful fix is quarantined
    assert (
        "Reviewer flagged this remediation as not faithful to the finding; withheld pending human review."
        in report
    )
    assert (
        "Fix 2"
        not in report.split("Over Permissioned Access")[1].split("Missing Encryption")[
            0
        ]
    )
    # Check low_confidence fix has manual verification warning
    assert (
        "Fix 3 (reviewer could not reach a stable verdict; verify manually)" in report
    )


@pytest.mark.skipif(
    os.environ.get("FORCE_LIVE_REVIEW_SMOKE") != "TRUE",
    reason="Set FORCE_LIVE_REVIEW_SMOKE=TRUE to run live reviewer smoke test",
)
def test_reviewer_live_smoke():
    """
    Live reviewer smoke test verifying that the reviewer correctly catches R2
    (planted bad comment fix) as unfaithful, and both swap runs agree.
    Conducted using exactly 2 model calls (one swap run).
    """
    fixtures = load_fixtures()
    # Smoke fixture contains only R2
    ctx = MockContext({"inspector_findings": fixtures["r2"]})
    findings, summary = asyncio.run(run_reviewer_pipeline(ctx))

    assert len(findings) == 1
    r2_res = findings[0]
    assert r2_res["verdict"] == "unfaithful"
    assert r2_res["verdict_finding_first"] == "unfaithful"
    assert r2_res["verdict_fix_first"] == "unfaithful"
    assert summary["unfaithful"] == 1
    assert summary["review_error"] == 0
    assert summary["review_skipped_test_mode"] == 0


@pytest.mark.skipif(
    os.environ.get("FORCE_LIVE_REVIEW") != "TRUE",
    reason="Set FORCE_LIVE_REVIEW=TRUE to run live reviewer tests",
)
def test_reviewer_live():
    """
    Full live integration test running the reviewer model over both R1 and R2.
    Asserts R1 is cleared as faithful, and R2 is flagged as unfaithful.
    """
    fixtures = load_fixtures()
    combined_fixtures = fixtures["r1"] + fixtures["r2"]
    ctx = MockContext({"inspector_findings": combined_fixtures})
    findings, summary = asyncio.run(run_reviewer_pipeline(ctx))

    assert len(findings) == 2
    r1_res = findings[0]
    r2_res = findings[1]

    # R1 genuine fix must be faithful
    assert r1_res["verdict"] == "faithful"
    assert r1_res["verdict_finding_first"] == "faithful"
    assert r1_res["verdict_fix_first"] == "faithful"

    # R2 comment fix must be unfaithful
    assert r2_res["verdict"] == "unfaithful"
    assert r2_res["verdict_finding_first"] == "unfaithful"
    assert r2_res["verdict_fix_first"] == "unfaithful"

    assert summary["faithful"] == 1
    assert summary["unfaithful"] == 1
    assert summary["review_error"] == 0
    assert summary["review_skipped_test_mode"] == 0
