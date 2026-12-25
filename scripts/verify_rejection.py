"""Require a scanner's expected nonzero exit and structured detection evidence."""
import json
import sys
from pathlib import Path


def qualifying(tool, report):
    if tool == "bandit":
        return [
            item for item in report["results"]
            if item.get("test_id") == "B602"
            and item.get("issue_severity") in {"MEDIUM", "HIGH"}
            and item.get("issue_confidence") in {"MEDIUM", "HIGH"}
        ]
    if tool == "pip-audit":
        return [
            vuln for dep in report["dependencies"]
            if dep.get("name", "").lower() == "urllib3"
            for vuln in dep.get("vulns", [])
        ]
    if tool == "trivy":
        return [
            vuln for result in report["Results"]
            for vuln in result.get("Vulnerabilities", []) or []
            if vuln.get("PkgName", "").lower() == "urllib3"
            and vuln.get("Severity") in {"HIGH", "CRITICAL"}
        ]
    raise ValueError("Unknown scanner")


def verify(tool, exit_code, report):
    if exit_code != 1:
        raise ValueError(f"{tool}: expected policy rejection (exit 1), got {exit_code}")
    findings = qualifying(tool, report)
    if not findings:
        raise ValueError(f"{tool}: no expected structured findings; rejection not verified")
    return len(findings)


def main():
    tool, code, path = sys.argv[1:]
    try:
        count = verify(tool, int(code), json.loads(Path(path).read_text()))
    except (ValueError, KeyError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"{tool}: confirmed rejection ({count} qualifying findings)")


if __name__ == "__main__":
    main()
