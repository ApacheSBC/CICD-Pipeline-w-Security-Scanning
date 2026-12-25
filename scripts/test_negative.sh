#!/usr/bin/env bash
# Only generate scan fixtures; never install the vulnerable package or run fixture code.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p reports
rc=0
case "${1:-}" in
  bandit)
    cat > "$tmp/fixture.py" <<'PY'
import subprocess
def fixture(command):
    subprocess.run(command, shell=True)
PY
    bandit -r "$tmp" -ll -ii -f json -o reports/negative-bandit.json || rc=$?
    ;;
  pip-audit)
    printf 'urllib3==1.26.5\n' > "$tmp/requirements.txt"
    pip-audit --strict --no-deps --disable-pip -r "$tmp/requirements.txt" -f json -o reports/negative-pip-audit.json || rc=$?
    ;;
  trivy)
    printf 'urllib3==1.26.5\n' > "$tmp/requirements.txt"
    trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --format json --output reports/negative-trivy.json "$tmp" || rc=$?
    ;;
  *) echo "Usage: $0 bandit|pip-audit|trivy" >&2; exit 2 ;;
esac
python scripts/verify_rejection.py "$1" "$rc" "reports/negative-$1.json"
