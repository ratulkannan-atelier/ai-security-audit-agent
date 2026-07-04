import json
import os
import subprocess
import tempfile
import winreg
from typing import Any

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel


# Define Models
class Location(BaseModel):
    file: str
    line: int | None = None
    resource: str | None = None
    package: str | None = None


class FindingCard(BaseModel):
    source: str
    rule_id: str
    title: str
    location: Location
    severity: str | None = None
    raw: dict[str, Any]


class ScanResponse(BaseModel):
    findings: list[FindingCard]
    metadata: dict[str, Any]


# Initialize FastMCP Server
mcp = FastMCP("Security Scanners Server")


def get_refreshed_env() -> dict[str, str]:
    """Helper to query Machine and User PATH from registry to get up-to-date environments."""
    env = os.environ.copy()
    try:
        # Load Machine PATH
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ) as key:
            machine_path, _ = winreg.QueryValueEx(key, "Path")
        # Load User PATH
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            user_path, _ = winreg.QueryValueEx(key, "Path")

        # Combine paths
        refreshed_path = machine_path + ";" + user_path

        # Add typical Local Bin directory for uv tools
        local_bin = os.path.expandvars(r"%USERPROFILE%\.local\bin")
        if local_bin not in refreshed_path:
            refreshed_path += ";" + local_bin

        env["PATH"] = refreshed_path
    except Exception:
        # Fallback to current os.environ if registry query fails
        pass
    return env


def get_tool_version(cmd: list[str]) -> str:
    """Helper to run a version command and return a clean version string."""
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, env=get_refreshed_env(), shell=False
        )
        out = res.stdout.strip()
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        for line in lines:
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
            if any(c.isdigit() for c in line) and not any(
                word in line.lower() for word in ["file", "association", "warn"]
            ):
                return line
        return lines[-1] if lines else "unknown"
    except Exception as e:
        return f"error: {e!s}"


# Pre-fetch versions for run metadata
GITLEAKS_VERSION = get_tool_version(["gitleaks", "version"])
CHECKOV_VERSION = get_tool_version(
    ["uv", "tool", "run", "--from", "checkov", "checkov", "--version"]
)
TRIVY_VERSION = get_tool_version(["trivy", "version"])


@mcp.tool()
def scan_secrets(path: str) -> str:
    """Runs gitleaks to scan for secrets in the specified folder path.

    Args:
        path: Absolute or relative directory path to scan.

    Returns:
        JSON string of ScanResponse containing finding cards and metadata.
    """
    if not os.path.isdir(path):
        raise ValueError(f"Path is not a valid directory: {path}")

    # Create a tempfile for gitleaks report
    temp_fd, temp_file_path = tempfile.mkstemp(suffix=".json")
    os.close(temp_fd)

    cmd = [
        "gitleaks",
        "dir",
        path,
        "--report-format",
        "json",
        "--report-path",
        temp_file_path,
    ]

    try:
        # Run gitleaks.
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=get_refreshed_env(),
                shell=False,
            )
        except FileNotFoundError as e:
            raise RuntimeError(f"gitleaks binary not found: {e!s}") from e

        if res.returncode == 0:
            # The scan was clean, return an empty findings list
            findings = []
        elif res.returncode == 1:
            # Leaks found: report file MUST exist, be non-empty, and parse to a non-empty list
            if (
                not os.path.exists(temp_file_path)
                or os.path.getsize(temp_file_path) == 0
            ):
                raise RuntimeError(
                    "gitleaks reported leaks (exit code 1) but no readable report file was produced."
                )
            try:
                with open(temp_file_path, encoding="utf-8") as f:
                    raw_findings = json.load(f)
            except Exception as e:
                raise RuntimeError(
                    f"gitleaks reported leaks (exit code 1) but the report failed to parse as JSON: {e!s}"
                ) from e

            if not isinstance(raw_findings, list) or len(raw_findings) == 0:
                raise RuntimeError(
                    "gitleaks reported leaks (exit code 1) but report was empty or not a list."
                )

            findings = []
            for item in raw_findings:
                file_rel = item.get("File", "").replace("\\", "/")
                findings.append(
                    FindingCard(
                        source="gitleaks",
                        rule_id=item.get("RuleID", "unknown"),
                        title=item.get("Description", "Exposed Secret"),
                        location=Location(file=file_rel, line=item.get("StartLine")),
                        severity=None,
                        raw=item,
                    )
                )
        else:
            raise RuntimeError(
                f"gitleaks command exited with error code {res.returncode}.\n"
                f"Stdout: {res.stdout}\nStderr: {res.stderr}"
            )

        response = ScanResponse(
            findings=findings,
            metadata={
                "tool": "gitleaks",
                "version": GITLEAKS_VERSION,
                "exit_code": res.returncode,
                "scanned_path": path,
            },
        )
        return response.model_dump_json()

    finally:
        # Clean up temp file
        if os.path.exists(temp_file_path):
            try:
                os.unlink(temp_file_path)
            except Exception:
                pass


@mcp.tool()
def scan_cloud_config(path: str) -> str:
    """Runs checkov to scan for cloud misconfigurations in the specified folder path.

    Args:
        path: Absolute or relative directory path containing terraform files.

    Returns:
        JSON string of ScanResponse containing finding cards and metadata.
    """
    if not os.path.isdir(path):
        raise ValueError(f"Path is not a valid directory: {path}")

    cmd = [
        "uv",
        "tool",
        "run",
        "--from",
        "checkov",
        "checkov",
        "-d",
        path,
        "-o",
        "json",
        "--compact",
        "--quiet",
        "--check",
        "CKV_AWS_62,CKV_AWS_63,CKV_AWS_355,CKV_AWS_53,CKV_AWS_54,CKV_AWS_55,CKV_AWS_56,CKV2_AWS_6,CKV_AWS_24,CKV_AWS_16,CKV_AWS_145",
    ]

    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, env=get_refreshed_env(), shell=False
        )
    except FileNotFoundError as e:
        raise RuntimeError(f"uv/checkov binary not found: {e!s}") from e

    # Checkov exits with non-zero when checks fail; this is not a tool failure.
    # Output check: must contain parseable JSON.
    out = res.stdout.strip()
    if not out:
        raise RuntimeError(
            f"checkov returned empty output.\n"
            f"Exit code: {res.returncode}\nStderr: {res.stderr}"
        )

    try:
        # Clean potential Windows messages before JSON body if present
        json_start = out.find("{")
        if json_start != -1:
            out = out[json_start:]
        data = json.loads(out)
    except Exception as e:
        raise RuntimeError(
            f"Failed to parse checkov JSON: {e!s}.\n"
            f"Stdout was:\n{res.stdout}\nStderr:\n{res.stderr}"
        ) from e

    # Checkov returns either a dict or a list of dicts (if multiple frameworks are scanned)
    reports = data if isinstance(data, list) else [data]

    findings = []
    for report in reports:
        if not isinstance(report, dict) or "results" not in report:
            # If structure is unexpected, raise error
            raise RuntimeError(f"Unexpected checkov report structure: {report}")

        results = report["results"]
        if not isinstance(results, dict) or "failed_checks" not in results:
            continue

        failed_checks = results["failed_checks"]
        if not isinstance(failed_checks, list):
            continue

        for check in failed_checks:
            file_rel = check.get("file_path", "").lstrip("/\\").replace("\\", "/")
            line_range = check.get("file_line_range")
            line = (
                line_range[0]
                if isinstance(line_range, list) and len(line_range) > 0
                else None
            )

            findings.append(
                FindingCard(
                    source="checkov",
                    rule_id=check.get("check_id", "unknown"),
                    title=check.get("check_name", "Misconfiguration"),
                    location=Location(
                        file=file_rel, line=line, resource=check.get("resource")
                    ),
                    severity=None,
                    raw=check,
                )
            )

    response = ScanResponse(
        findings=findings,
        metadata={
            "tool": "checkov",
            "version": CHECKOV_VERSION,
            "exit_code": res.returncode,
            "scanned_path": path,
        },
    )
    return response.model_dump_json()


@mcp.tool()
def scan_dependencies(path: str) -> str:
    """Runs trivy to scan for vulnerable dependencies in the specified folder path.

    Args:
        path: Absolute or relative directory path to scan.

    Returns:
        JSON string of ScanResponse containing finding cards and metadata.
    """
    if not os.path.isdir(path):
        raise ValueError(f"Path is not a valid directory: {path}")

    cmd = ["trivy", "fs", "--scanners", "vuln", "--format", "json", path]

    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, env=get_refreshed_env(), shell=False
        )
    except FileNotFoundError as e:
        raise RuntimeError(f"trivy binary not found: {e!s}") from e

    # Trivy exits with 0 on successful scan
    if res.returncode != 0:
        raise RuntimeError(
            f"trivy command exited with error code {res.returncode}.\n"
            f"Stdout: {res.stdout}\nStderr: {res.stderr}"
        )

    out = res.stdout.strip()
    if not out:
        raise RuntimeError("trivy returned empty output.")

    try:
        data = json.loads(out)
    except Exception as e:
        raise RuntimeError(
            f"Failed to parse trivy JSON: {e!s}.\n"
            f"Stdout was:\n{res.stdout}\nStderr:\n{res.stderr}"
        ) from e

    if "Results" not in data:
        raise RuntimeError(
            "Unexpected trivy report structure: 'Results' key is missing."
        )

    findings = []
    results = data.get("Results") or []
    for result in results:
        target = result.get("Target", "").replace("\\", "/")
        vulns = result.get("Vulnerabilities") or []
        for vuln in vulns:
            pkg_name = vuln.get("PkgName", "unknown")
            installed = vuln.get("InstalledVersion", "unknown")
            fixed = vuln.get("FixedVersion", "unknown")

            findings.append(
                FindingCard(
                    source="trivy",
                    rule_id=vuln.get("VulnerabilityID", "unknown"),
                    title=vuln.get("Title")
                    or vuln.get("Description")
                    or vuln.get("VulnerabilityID", "Vulnerable Dependency"),
                    location=Location(
                        file=target,
                        package=f"{pkg_name} (installed: {installed}, fixed: {fixed})",
                    ),
                    severity=vuln.get("Severity"),
                    raw=vuln,
                )
            )

    response = ScanResponse(
        findings=findings,
        metadata={
            "tool": "trivy",
            "version": TRIVY_VERSION,
            "exit_code": res.returncode,
            "scanned_path": path,
        },
    )
    return response.model_dump_json()


if __name__ == "__main__":
    mcp.run()
