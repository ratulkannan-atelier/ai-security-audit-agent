from evals.scorecard import run_scorecard


def test_scorecard_regression():
    """
    Integration regression guard test. Runs the deterministic scorecard
    against demo_repo and asserts that all checks pass.
    No model calls are performed.
    """
    res = run_scorecard()
    assert res["passed"] is True, f"Scorecard failed: {res}"
