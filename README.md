# CI/CD pipeline — security enforcement lab

A small, runnable Python command-line security lab demonstrating how GitHub Actions rejects vulnerable code and dependencies rather than simply reporting findings. It is not a production deployment.

[![CI security enforcement](https://github.com/ApacheSBC/CICD-Pipeline-w-Security-Scanning/actions/workflows/security.yml/badge.svg)](https://github.com/ApacheSBC/CICD-Pipeline-w-Security-Scanning/actions/workflows/security.yml)

## Architecture

```mermaid
flowchart LR
    A["Pull request or main push"] --> B["Unit tests and Bandit"]
    A --> C["pip-audit"]
    A --> D["Trivy candidate filesystem"]
    B --> E["CI result and artifacts"]
    C --> E
    D --> E
    F["Isolated negative scan fixtures"] --> B
    F --> C
    F --> D
```

| Scanner | Scope | Blocking policy |
|---|---|---|
| Bandit | Python application source | Medium/high severity and medium/high confidence findings |
| pip-audit | Exact pinned application dependencies for the runner | Every known advisory; skipped packages and tool failures treated as errors |
| Trivy | Tracked candidate filesystem: vulnerabilities, secrets, misconfigurations | High/critical findings |

Three parallel jobs run on PRs to main, pushes to main and manual dispatch. The workflow token is read-only and actions/tools are version-pinned; Trivy's release archive is checksum-verified. JSON reports and test logs are uploaded for 30 days, including on failure. Trivy secret matches and code snippets are removed from the published report while retaining rule and location metadata. Unlike the prior workflow, scanner exit codes are not suppressed. Artifact reporting replaces Security-tab SARIF uploads, eliminating the need for elevated security-events permissions. GitHub branch-protection rules are not modified or claimed.

## Local reference application

Python 3.13 is the CI runtime.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-security.txt
python -m app.main command status
python -m app.main read welcome.txt
python -m unittest discover -s tests -v
```

The previous unsafe shell call, arbitrary file access and hardcoded demonstration password are replaced by allowlisted local actions and synthetic in-memory documents. Click is a real pinned CLI dependency. No shell is invoked, no external service is contacted, and no credentials are needed.

## Reproduce the gates

```bash
mkdir -p reports
bandit -r app/ -ll -ii -f json -o reports/bandit.json
pip-audit --strict --no-deps --disable-pip -r requirements.txt -f json -o reports/pip-audit.json
```

Run the isolated negative controls using `bash scripts/test_negative.sh bandit` and `bash scripts/test_negative.sh pip-audit`. The Trivy installer targets Linux x86_64; in CI, its workflow scans a clean tracked snapshot and runs `bash scripts/test_negative.sh trivy` after installing the scanner.

| Negative control | Expected evidence |
|---|---|
| Bandit | B602 finding for an ephemeral unsafe shell-call source fixture |
| pip-audit | Known advisory from an outdated pinned dependency fixture |
| Trivy | High/critical finding for the same vulnerable dependency manifest |

Fixtures are generated in a temporary directory, never run or installed. A nonzero exit alone is insufficient: the verifier requires the expected structured finding and policy-rejection status. Unexpected successes, missing reports and scanner errors fail the check. The reference itself is scanned separately.

## Evidence and limits

See [GitHub Actions](https://github.com/ApacheSBC/CICD-Pipeline-w-Security-Scanning/actions) for actual run results and artifacts. The original April 2026 demonstration contained an unused hardcoded credential-like value in `app/main.py`. It was removed from the candidate application, and an exact-value comparison across all tracked candidate files confirmed it was absent. Its presence in historical commits is not removed by this change; the filesystem scan does not inspect Git history or establish whether the value was ever reused outside the lab. Any real reused credential must be rotated or revoked. No history rewrite or external incident closure is claimed. Advisory results are point-in-time. This is a filesystem scanner exercise, not a container scan, full pen test, SBOM, or deployed service.

Skills demonstrated: secure Python practices, dependency risk management, SAST, filesystem scanning, security gate enforcement and reproducible scanner verification.
