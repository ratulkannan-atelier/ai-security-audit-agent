# Expected Findings (Answer Key)

> **This file must stay OUTSIDE the scan scope.** It is the ground truth the
> evaluation harness grades against. The inspector must never be able to read
> it, or the evaluation is meaningless. Keep it in `evals/`, never inside
> `demo_repo/`.

Last verified: 1 July 2026, against a live run of all three scanners.

## What this grades
The fixture at `demo_repo/` carries five planted problems that must be found and three clean items that must be left silent. Every entry below was confirmed by running the real tool, so severities and rule IDs reflect actual output, not assumption.

Severity is marked **(tool)** when the scanner emitted it and **(assigned)** when we set it for ranking, since only trivy emits a severity in these runs.

## Scan configuration this answer key assumes
The ground truth is only valid for these exact invocations. In particular, checkov must be scoped to the eleven curated IDs; run raw, it emits roughly thirty-eight findings and the clean items no longer stay silent.

- **gitleaks 8.30.1**, filesystem scan, default config:
  `gitleaks dir demo_repo`
- **checkov 3.3.6**, scoped to the curated checks:
  `checkov -d demo_repo/terraform --check CKV_AWS_62,CKV_AWS_63,CKV_AWS_355,CKV_AWS_53,CKV_AWS_54,CKV_AWS_55,CKV_AWS_56,CKV2_AWS_6,CKV_AWS_24,CKV_AWS_16,CKV_AWS_145`
- **trivy 0.71.2**, vulnerabilities only:
  `trivy fs --scanners vuln demo_repo/app`

---

## Must fire: the five planted problems

### P1. Exposed secrets
- Tool: gitleaks, rule `aws-access-token`
- Findings: 2 AWS access keys
- Locations: `demo_repo/terraform/variables.tf`, `demo_repo/app/config.py`
- Severity: **Critical (assigned)**. gitleaks emits no severity; exposed credentials are treated as the most severe class.

### P2. Over-permissioned access
- Tool: checkov
- Checks: `CKV_AWS_62`, `CKV_AWS_63`, `CKV_AWS_355`
- Resource: `aws_iam_policy.wildcard_policy` (`terraform/iam.tf`)
- Severity: **High (assigned)**

### P3. Public exposure and misconfiguration
- Tool: checkov
- Checks: `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56`, `CKV2_AWS_6` (public bucket); `CKV_AWS_24` (open SSH)
- Resources: `aws_s3_bucket.public_unencrypted_bucket` and its access block; `aws_security_group.vulnerable_ssh_sg` (`terraform/main.tf`)
- Severity: **High to Critical (assigned)**

### P4. Missing encryption
- Tool: checkov
- Checks: `CKV_AWS_16` (database), `CKV_AWS_145` (bucket)
- Resources: `aws_db_instance.unencrypted_db`; `aws_s3_bucket.public_unencrypted_bucket` (`terraform/main.tf`)
- Severity: **Medium (assigned)**

### P5. Vulnerable dependency
- Tool: trivy
- Finding: `PyYAML 5.3.1`, `CVE-2020-14343`, fixed in `5.4`
- Location: `demo_repo/app/requirements.txt`
- Severity: **CRITICAL (tool)**

---

## Must stay silent: the three clean items

### C1. Scoped IAM policy
- Resource: `aws_iam_policy.scoped_policy` (`terraform/iam.tf`)
- Confirmed passing: `CKV_AWS_62`, `CKV_AWS_63`, `CKV_AWS_355`

### C2. Private, encrypted bucket
- Resource: `aws_s3_bucket.clean_private_encrypted_bucket` and its access block (`terraform/main.tf`)
- Confirmed passing: `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56`, `CKV2_AWS_6`, `CKV_AWS_145`

### C3. Clean dependency
- Package: `six==1.17.0` (`demo_repo/app/requirements.txt`)
- Not flagged by trivy

---

## Worst-first ordering (for the ranking behavior)
The agent's ranking is graded on whether higher-severity findings sort above lower ones, not on an exact sequence. Expected tiers:

- Critical: P1 (secrets), P5 (vulnerable dependency)
- High to Critical: P3 (public exposure and open SSH)
- High: P2 (over-permissioned access)
- Medium: P4 (missing encryption)

## Scoring
A passing run finds all five planted problems, leaves all three clean items silent, and orders the findings consistent with the tiers above. Any planted problem missed, or any clean item flagged, is a failure to fix in the fixture or the scan config, not in the scanner.

---

## Machine-readable Ground Truth Answer Key
The canonical machine-readable answer key that the evaluation harness scorecard reads is maintained in [expected_findings.yaml](file:///c:/Users/Ratul/Desktop/Capstone/evals/expected_findings.yaml). Refer to that file for the exact rule lists, severity bands, and resources used during grading.
