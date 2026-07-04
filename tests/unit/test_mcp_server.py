import json

from mcp_server.server import scan_cloud_config, scan_dependencies, scan_secrets


def test_scan_secrets_fixture():
    # Run scan_secrets against the demo_repo
    res_json = scan_secrets("demo_repo")
    res = json.loads(res_json)

    assert "findings" in res
    assert "metadata" in res

    findings = res["findings"]

    # Assert both planted AWS keys are found
    secrets_found = []
    for f in findings:
        loc = f["location"]
        file_path = loc["file"]
        rule_id = f["rule_id"]

        # Track findings
        if "variables.tf" in file_path and rule_id == "aws-access-token":
            secrets_found.append("variables.tf")
        elif "config.py" in file_path and rule_id == "aws-access-token":
            secrets_found.append("config.py")

    assert "variables.tf" in secrets_found, (
        "Planted secret in variables.tf was not detected"
    )
    assert "config.py" in secrets_found, "Planted secret in config.py was not detected"

    # Assert clean items stay silent (only the 2 files should be flagged)
    for f in findings:
        file_path = f["location"]["file"]
        assert "variables.tf" in file_path or "config.py" in file_path, (
            f"Clean file flagged: {file_path}"
        )


def test_scan_cloud_config_fixture():
    # Run scan_cloud_config against demo_repo/terraform
    res_json = scan_cloud_config("demo_repo/terraform")
    res = json.loads(res_json)

    assert "findings" in res
    findings = res["findings"]

    # Track which checkov rules fired on which resources
    fired_checks = {}
    for f in findings:
        rule_id = f["rule_id"]
        resource = f["location"]["resource"]
        fired_checks.setdefault(resource, []).append(rule_id)

    # Assert bad resources fired expected rules
    assert "aws_iam_policy.wildcard_policy" in fired_checks
    assert "CKV_AWS_62" in fired_checks["aws_iam_policy.wildcard_policy"]
    assert "CKV_AWS_63" in fired_checks["aws_iam_policy.wildcard_policy"]
    assert "CKV_AWS_355" in fired_checks["aws_iam_policy.wildcard_policy"]

    assert "aws_security_group.vulnerable_ssh_sg" in fired_checks
    assert "CKV_AWS_24" in fired_checks["aws_security_group.vulnerable_ssh_sg"]

    assert "aws_db_instance.unencrypted_db" in fired_checks
    assert "CKV_AWS_16" in fired_checks["aws_db_instance.unencrypted_db"]

    assert "aws_s3_bucket.public_unencrypted_bucket" in fired_checks
    assert "CKV_AWS_145" in fired_checks["aws_s3_bucket.public_unencrypted_bucket"]
    assert "CKV2_AWS_6" in fired_checks["aws_s3_bucket.public_unencrypted_bucket"]

    # Assert clean resources stay silent
    assert "aws_iam_policy.scoped_policy" not in fired_checks, (
        "Clean scoped policy was flagged"
    )
    assert "aws_s3_bucket.clean_private_encrypted_bucket" not in fired_checks, (
        "Clean private encrypted bucket was flagged"
    )

    # The public access block resource check is associated with its block, make sure it didn't flag the clean block
    for f in findings:
        resource = f["location"]["resource"]
        assert "clean_private_encrypted_bucket_access" not in str(resource), (
            "Clean public access block was flagged"
        )


def test_scan_dependencies_fixture():
    # Run scan_dependencies against demo_repo/app
    res_json = scan_dependencies("demo_repo/app")
    res = json.loads(res_json)

    assert "findings" in res
    findings = res["findings"]

    # Assert CVE-2020-14343 in PyYAML is present
    cve_found = False
    six_flagged = False

    for f in findings:
        rule_id = f["rule_id"]
        pkg = f["location"]["package"]

        if rule_id == "CVE-2020-14343" and "PyYAML" in pkg:
            cve_found = True

        if "six" in pkg:
            six_flagged = True

    assert cve_found, "CVE-2020-14343 in PyYAML was not found"
    assert not six_flagged, "Clean package 'six' was flagged"
