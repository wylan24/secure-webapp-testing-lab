# Semgrep

**What it does:** static analysis with pattern rules. Rules match code structure,
not just text, and can be written in YAML by anyone.

**Install:** `pipx install semgrep`, or use the Docker image `semgrep/semgrep`.

**Command used here** (from `scripts/run-all.sh`):

```bash
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.189.0 \
  semgrep scan --config p/owasp-top-ten --config p/python --config p/flask \
               --config /src/scanners/semgrep --metrics=off \
               --sarif-output=evidence/before/semgrep/semgrep.sarif \
               --json-output=evidence/before/semgrep/semgrep.json \
               /src/app/vulnerable
```

Rulesets: three from the Semgrep Registry (`p/owasp-top-ten`, `p/python`,
`p/flask`) plus three custom rules in
[`scanners/semgrep/custom-rules.yml`](../../scanners/semgrep/custom-rules.yml):

| Rule | Catches | Why custom |
|---|---|---|
| `swa-jinja-safe-filter` | `{{ x\|safe }}` in templates (SWA-INPV-02) | Registry rules did not flag the template in this app |
| `swa-note-query-without-owner-check` | `SELECT/UPDATE ... notes WHERE id = ?` without `owner_id` (SWA-ATHZ-01) | Authorisation is app-specific; no generic rule can know which tables are per-user |
| `swa-outbound-request-without-ssrf-controls` | `requests.get(url)` without `validate_url(url)` or with redirects on (SWA-INPV-03) | Open-source Semgrep taint tracking does not follow data across files (`app.py` -> `importer.py`) |

**Reading the output:** `semgrep.json` -> `results[]`: `check_id`, `path`,
`start.line`, `extra.severity` (ERROR/WARNING/INFO), `extra.message`. The SARIF
file is uploaded to GitHub code scanning by CI.

**Triage:** a finding that is wrong is suppressed in the code with
`# nosemgrep: <rule-id>` and a comment saying why. There is one such case in
`app/secure/app.py` (a rate-limit key function that a rule took for a view).

**Limits:** registry rules missed the f-string SQL injection in this app (Bandit
found it). Partial-parsing warnings on Jinja templates are expected (Semgrep
parses them as HTML). No knowledge of who owns which record.
