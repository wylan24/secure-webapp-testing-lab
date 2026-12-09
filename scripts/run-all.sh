#!/usr/bin/env bash
# Run every security tool against the vulnerable ("before") and secure ("after")
# apps and write the results to evidence/before and evidence/after.
#
# Requirements: Docker (with compose) and bash. On Windows use Git Bash.
# Usage:  bash scripts/run-all.sh            # everything
#         SKIP_ZAP_FULL=1 bash scripts/run-all.sh   # skip the slow active scan
#
# Safety: dynamic tools run inside the compose networks and only target the
# "vulnerable" and "secure" containers. Nothing scans an external host. ZAP runs
# on the "scan" network, which is internal (no route to the internet), so even
# out-of-band test payloads cannot reach anything outside this machine.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# Docker needs a host path it understands (C:/... on Windows Git Bash).
ROOT_HOST="$(pwd -W 2>/dev/null || pwd)"
# Stop Git Bash from rewriting container paths such as /src.
export MSYS_NO_PATHCONV=1

# Pinned tool images (checked to exist on 2026-12-10). Digests are recorded in RUN_INFO.json.
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.189.0}"
GITLEAKS_IMAGE="${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.30.1}"
OSV_IMAGE="${OSV_IMAGE:-ghcr.io/google/osv-scanner:v2.7.1}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.1}"
TOOLS_IMAGE="swa-lab-tools:local"
NETWORK="swa-lab_lab"        # tests: apps + datasource + internal service
SCAN_NETWORK="swa-lab_scan"  # ZAP: the two apps only, no internet
SEMGREP_CONFIGS=(--config p/owasp-top-ten --config p/python --config p/flask --config /src/scanners/semgrep)

log() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
run() { echo "+ $*"; "$@"; }

declare -A APP_URL=([vulnerable]="http://vulnerable:8000" [secure]="https://secure:8000")
declare -A PHASE=([vulnerable]="before" [secure]="after")

log "Building and starting the lab"
run docker compose up -d --build --wait || { echo "docker compose failed"; exit 1; }
run docker build -q -t "$TOOLS_IMAGE" -f scanners/tools.Dockerfile scanners >/dev/null
for img in "$SEMGREP_IMAGE" "$GITLEAKS_IMAGE" "$OSV_IMAGE" "$ZAP_IMAGE"; do run docker pull -q "$img" >/dev/null; done

tools() { docker run --rm -v "$ROOT_HOST:/src" -w /src "$@"; }
tools_net() { docker run --rm --network "$NETWORK" -v "$ROOT_HOST:/src" -w /src "$@"; }
digest() { docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$1" 2>/dev/null; }

for app in vulnerable secure; do
  phase="${PHASE[$app]}"; url="${APP_URL[$app]}"; out="evidence/$phase"
  rm -rf "$out"; mkdir -p "$out"/{semgrep,bandit,pip-audit,osv-scanner,gitleaks,zap-baseline,zap-full,pytest}

  log "[$phase] Semgrep (SAST) on app/$app"
  tools "$SEMGREP_IMAGE" semgrep scan "${SEMGREP_CONFIGS[@]}" --metrics=off --quiet \
    --sarif-output="/src/$out/semgrep/semgrep.sarif" --json-output="/src/$out/semgrep/semgrep.json" \
    "/src/app/$app" > "$out/semgrep/semgrep.txt" 2>&1
  echo "exit=$?" >> "$out/semgrep/semgrep.txt"

  log "[$phase] Bandit (SAST) on app/$app"
  tools "$TOOLS_IMAGE" bandit -r "app/$app" -f sarif -o "$out/bandit/bandit.sarif" --exit-zero -q
  tools "$TOOLS_IMAGE" bandit -r "app/$app" -f json -o "$out/bandit/bandit.json" --exit-zero -q
  tools "$TOOLS_IMAGE" bandit -r "app/$app" -f txt -o "$out/bandit/bandit.txt" --exit-zero -q

  log "[$phase] pip-audit (SCA) on app/$app/requirements.txt"
  tools "$TOOLS_IMAGE" pip-audit -r "app/$app/requirements.txt" --no-deps --disable-pip --desc on \
    -f json -o "$out/pip-audit/pip-audit.json"
  echo "exit=$?" > "$out/pip-audit/exit-code.txt"
  tools "$TOOLS_IMAGE" pip-audit -r "app/$app/requirements.txt" --no-deps --disable-pip \
    -f markdown -o "$out/pip-audit/pip-audit.md" || true

  log "[$phase] OSV-Scanner (SCA) on app/$app/requirements.txt"
  tools "$OSV_IMAGE" scan source -L "/src/app/$app/requirements.txt" --format sarif \
    --output-file "/src/$out/osv-scanner/osv-scanner.sarif"
  echo "exit=$?" > "$out/osv-scanner/exit-code.txt"
  tools "$OSV_IMAGE" scan source -L "/src/app/$app/requirements.txt" --format json \
    --output-file "/src/$out/osv-scanner/osv-scanner.json" || true

  log "[$phase] gitleaks (secrets) on app/$app, default rules, no allowlist"
  # --config points at an empty-extends file so the repo allowlist is NOT used here:
  # this run shows what gitleaks finds in the code as it is.
  tools "$GITLEAKS_IMAGE" dir "/src/app/$app" --config /src/scanners/gitleaks/default-only.toml \
    --report-format sarif --report-path "/src/$out/gitleaks/gitleaks.sarif" --redact=50 --no-banner --exit-code 0
  tools "$GITLEAKS_IMAGE" dir "/src/app/$app" --config /src/scanners/gitleaks/default-only.toml \
    --report-format json --report-path "/src/$out/gitleaks/gitleaks.json" --redact=50 --no-banner --exit-code 0

  log "[$phase] Security regression tests (pytest) against $url"
  tools_net -e TARGET="$app" -e BASE_URL="$url" -e LAB=docker \
    -e SSRF_LOOPBACK_URL="http://127.0.0.1:8000/healthz" \
    "$TOOLS_IMAGE" python -m pytest -q --junitxml="$out/pytest/junit.xml" > "$out/pytest/pytest.txt" 2>&1
  echo "exit=$?" >> "$out/pytest/pytest.txt"
  tail -3 "$out/pytest/pytest.txt"

  log "[$phase] ZAP baseline (passive DAST) against $url"
  docker run --rm --network "$SCAN_NETWORK" -v "$ROOT_HOST/$out/zap-baseline:/zap/wrk/:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "$url" -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md -I \
    > "$out/zap-baseline/zap-baseline.log" 2>&1
  echo "exit=$?" >> "$out/zap-baseline/zap-baseline.log"

  if [[ "${SKIP_ZAP_FULL:-0}" != "1" ]]; then
    log "[$phase] ZAP authenticated active scan (Automation Framework) against $url"
    docker run --rm --network "$SCAN_NETWORK" -e TARGET_URL="$url" \
      -v "$ROOT_HOST/scanners/zap:/zap/plan:ro" -v "$ROOT_HOST/$out/zap-full:/zap/wrk/:rw" "$ZAP_IMAGE" \
      zap.sh -cmd -autorun /zap/plan/automation.yaml \
      > "$out/zap-full/zap-full.log" 2>&1
    echo "exit=$?" >> "$out/zap-full/zap-full.log"
  else
    echo "not run: SKIP_ZAP_FULL=1" > "$out/zap-full/NOT_RUN.txt"
  fi

  log "[$phase] Recording run information"
  cat > "$out/RUN_INFO.json" <<EOF
{
  "phase": "$phase",
  "app": "app/$app",
  "target_url": "$url",
  "date_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "git_commit": "$(git rev-parse HEAD)",
  "git_dirty": $( [[ -n "$(git status --porcelain -- app scanners tests)" ]] && echo true || echo false ),
  "tools": {
    "semgrep": "$(tools "$SEMGREP_IMAGE" semgrep --version 2>/dev/null | tail -1)",
    "bandit": "$(tools "$TOOLS_IMAGE" bandit --version 2>/dev/null | head -1)",
    "pip-audit": "$(tools "$TOOLS_IMAGE" pip-audit --version 2>/dev/null)",
    "pytest": "$(tools "$TOOLS_IMAGE" python -m pytest --version 2>&1 | head -1)",
    "osv-scanner": "$(tools "$OSV_IMAGE" --version 2>/dev/null | head -1)",
    "gitleaks": "$(tools "$GITLEAKS_IMAGE" version 2>/dev/null)",
    "zap": "$(docker run --rm "$ZAP_IMAGE" zap.sh -cmd -version 2>/dev/null | tail -1)"
  },
  "images": {
    "semgrep": "$(digest "$SEMGREP_IMAGE")",
    "gitleaks": "$(digest "$GITLEAKS_IMAGE")",
    "osv-scanner": "$(digest "$OSV_IMAGE")",
    "zap": "$(digest "$ZAP_IMAGE")",
    "tools": "$(digest "$TOOLS_IMAGE")"
  }
}
EOF
done

log "gitleaks on the full Git history with the repository config (.gitleaks.toml)"
mkdir -p evidence/repo
tools "$GITLEAKS_IMAGE" git /src --config /src/.gitleaks.toml --report-format sarif \
  --report-path /src/evidence/repo/gitleaks-history.sarif --redact=50 --no-banner > evidence/repo/gitleaks-history.txt 2>&1
echo "exit=$?" >> evidence/repo/gitleaks-history.txt

log "Summarising"
tools "$TOOLS_IMAGE" python scripts/summarise.py
echo "Done. See evidence/SUMMARY.md"
