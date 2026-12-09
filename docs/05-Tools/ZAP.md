# OWASP ZAP

**What it does:** DAST. Crawls the running app, watches responses (passive scan)
and sends attack requests (active scan). Finds what is visible over HTTP.

**Install:** Docker image `ghcr.io/zaproxy/zaproxy` (used here) or the desktop app.

**Commands used here** (ZAP runs inside the compose network, so it only reaches
the lab containers):

```bash
# Baseline: spider for 1 minute + passive scan only. Safe, fast.
docker run --rm --network swa-lab_lab -v "$PWD/evidence/before/zap-baseline:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:2.17.1 zap-baseline.py -t http://vulnerable:8000 \
  -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md -I

# Authenticated spider + active scan (Automation Framework)
docker run --rm --network swa-lab_lab -e TARGET_URL=http://vulnerable:8000 \
  -v "$PWD/scanners/zap:/zap/plan:ro" -v "$PWD/evidence/before/zap-full:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:2.17.1 zap.sh -cmd -addonuninstall oast -autorun /zap/plan/automation.yaml
```

The plan [`scanners/zap/automation.yaml`](../../scanners/zap/automation.yaml)
logs in as the test user `alice`, spiders, waits for the passive scan, runs the
active scan and writes HTML, JSON and SARIF reports.

**Safety settings:** the OAST add-on (out-of-band callbacks to internet services)
is uninstalled and the rules that need it (SSRF 40046, Log4Shell 40043,
Spring4Shell 40045) are off, so no traffic leaves the machine. As a result ZAP
does not test SSRF here; the regression tests do.

**Reading the output:** JSON `site[].alerts[]`: `pluginid`, `name`, `riskcode`
(3 high, 2 medium, 1 low, 0 info), `confidence`, `instances[]` (URL, parameter,
evidence). Exit code of the baseline script: 0 pass, 1 fail, 2 warnings; `-I`
makes warnings not fail.

**Limits:** cannot see code it does not reach; does not know that Bob must not
read Alice's note (IDOR); stored XSS only if the crawler revisits the page after
posting; active scans are slow and change data (they post comments and notes).
