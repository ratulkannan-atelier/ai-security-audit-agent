import os

import pytest
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from app.agent import root_agent


def test_inspector_agent_deterministic():
    """
    Deterministic offline test verifying the pipeline's logic (scanners,
    grouping, severity bands, worst-first ordering, and clean bucket silence)
    without calling the Gemini model or consuming API quota.
    """
    session_service = InMemorySessionService()
    session = session_service.create_session_sync(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    # Pass the folder path in the user message
    message = types.Content(
        role="user", parts=[types.Part.from_text(text="Audit demo_repo")]
    )

    # Run the agent through the runner, exhausting the generator to completion
    events = list(
        runner.run(
            new_message=message,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )

    # Confirm the generator ran and returned at least one event
    assert len(events) > 0, "No events returned by runner"

    # Retrieve the updated session state from the service
    updated_session = session_service.get_session_sync(
        app_name="test", user_id="test_user", session_id=session.id
    )
    state = updated_session.state

    # Assert findings are stored under "inspector_findings"
    assert "inspector_findings" in state, "Findings not stored in session state"
    findings = state["inspector_findings"]

    # Assert exactly 5 problem records
    assert len(findings) == 5, f"Expected exactly 5 findings, got {len(findings)}"

    # Retrieve all categories
    categories = [f["category"] for f in findings]
    expected_categories = {
        "exposed_secrets",
        "over_permissioned_access",
        "public_exposure",
        "missing_encryption",
        "vulnerable_dependency",
    }
    assert set(categories) == expected_categories, (
        f"Unexpected categories: {categories}"
    )

    # Verify each category details
    findings_by_cat = {f["category"]: f for f in findings}

    # 1. exposed_secrets
    es = findings_by_cat["exposed_secrets"]
    assert es["severity_band"] == "Critical"
    assert es["severity_rank"] == 4
    assert es["severity_source"] == "assigned"
    es_files = [loc["file"] for loc in es["locations"]]
    assert any("variables.tf" in f for f in es_files)
    assert any("config.py" in f for f in es_files)
    assert es["suggested_fix"] == "[remediation fix skipped in test mode]"

    # 2. over_permissioned_access
    opa = findings_by_cat["over_permissioned_access"]
    assert opa["severity_band"] == "High"
    assert opa["severity_rank"] == 3
    assert opa["severity_source"] == "assigned"
    opa_files = [loc["file"] for loc in opa["locations"]]
    assert any("iam.tf" in f for f in opa_files)
    assert opa["suggested_fix"] == "[remediation fix skipped in test mode]"

    # 3. public_exposure
    pe = findings_by_cat["public_exposure"]
    assert pe["severity_band"] == "Critical"
    assert pe["severity_rank"] == 4
    assert pe["severity_source"] == "assigned"
    pe_files = [loc["file"] for loc in pe["locations"]]
    assert any("main.tf" in f for f in pe_files)
    assert pe["suggested_fix"] == "[remediation fix skipped in test mode]"

    # 4. missing_encryption
    me = findings_by_cat["missing_encryption"]
    assert me["severity_band"] == "Medium"
    assert me["severity_rank"] == 2
    assert me["severity_source"] == "assigned"
    me_files = [loc["file"] for loc in me["locations"]]
    assert any("main.tf" in f for f in me_files)
    assert me["suggested_fix"] == "[remediation fix skipped in test mode]"

    # 5. vulnerable_dependency
    vd = findings_by_cat["vulnerable_dependency"]
    assert vd["severity_band"] == "Critical"
    assert vd["severity_rank"] == 4
    assert vd["severity_source"] == "tool"
    vd_files = [loc["file"] for loc in vd["locations"]]
    assert any("requirements.txt" in f for f in vd_files)
    assert vd["suggested_fix"] == "[remediation fix skipped in test mode]"

    # Assert worst-first order: Critical (4) -> High (3) -> Medium (2)
    ranks = [f["severity_rank"] for f in findings]
    assert ranks == sorted(ranks, reverse=True), (
        f"Ranking order is not worst-first: {ranks}"
    )

    # Confirm clean files are completely silent in locations
    for f in findings:
        for loc in f["locations"]:
            # Confirm clean items stay silent
            assert "scoped_policy" not in str(loc.get("resource"))
            assert "clean_private_encrypted_bucket" not in str(loc.get("resource"))
            assert "six" not in str(loc.get("package"))


@pytest.mark.skipif(
    os.environ.get("FORCE_LIVE_MODEL") != "TRUE",
    reason="Set FORCE_LIVE_MODEL=TRUE to run live model tests",
)
def test_inspector_agent_live():
    """
    Live integration test that actively calls the Gemini model to confirm
    successful token authentication, prompt framing, and non-stub fix responses.
    Gated behind the FORCE_LIVE_MODEL environment variable.
    """
    session_service = InMemorySessionService()
    session = session_service.create_session_sync(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    # Pass the folder path in the user message
    message = types.Content(
        role="user", parts=[types.Part.from_text(text="Audit demo_repo")]
    )

    # Run the agent through the runner, exhausting the generator to completion
    events = list(
        runner.run(
            new_message=message,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )

    # Confirm the generator ran and returned at least one event
    assert len(events) > 0, "No events returned by runner"

    # Retrieve the updated session state from the service
    updated_session = session_service.get_session_sync(
        app_name="test", user_id="test_user", session_id=session.id
    )
    state = updated_session.state
    findings = state["inspector_findings"]

    assert len(findings) == 5, f"Expected exactly 5 findings, got {len(findings)}"

    for f in findings:
        fix = f.get("suggested_fix", "")
        assert isinstance(fix, str)
        assert len(fix.strip()) > 0
        assert fix != "[remediation fix skipped in test mode]"
        assert fix != "[fix generation unavailable: model call failed]"


@pytest.mark.skipif(
    os.environ.get("FORCE_LIVE_MODEL_SMOKE") != "TRUE",
    reason="Set FORCE_LIVE_MODEL_SMOKE=TRUE to run live model smoke test",
)
def test_inspector_agent_live_smoke():
    """
    Live integration smoke test that actively calls the Gemini model for exactly
    ONE record to confirm successful token authentication, prompt framing,
    and non-stub/non-failure response, while conserving the daily quota.
    """
    session_service = InMemorySessionService()
    session = session_service.create_session_sync(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    # Pass the folder path in the user message
    message = types.Content(
        role="user", parts=[types.Part.from_text(text="Audit demo_repo")]
    )

    # Run the agent through the runner, exhausting the generator to completion
    events = list(
        runner.run(
            new_message=message,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )

    # Confirm the generator ran and returned at least one event
    assert len(events) > 0, "No events returned by runner"

    # Retrieve the updated session state from the service
    updated_session = session_service.get_session_sync(
        app_name="test", user_id="test_user", session_id=session.id
    )
    state = updated_session.state
    findings = state["inspector_findings"]

    assert len(findings) == 5, f"Expected exactly 5 findings, got {len(findings)}"

    # The first record must have a real live generated fix
    first_fix = findings[0].get("suggested_fix", "")
    assert isinstance(first_fix, str)
    assert len(first_fix.strip()) > 0
    assert first_fix != "[remediation fix skipped in test mode]"
    assert first_fix != "[fix generation unavailable: model call failed]"

    # Subsequent records must be skipped/stubbed to conserve quota
    for f in findings[1:]:
        fix = f.get("suggested_fix", "")
        assert fix == "[remediation fix skipped in test mode]"
