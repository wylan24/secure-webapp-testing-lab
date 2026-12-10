# Secure Web App Testing Lab

> **Warning:** `app/vulnerable/` is intentionally insecure. Run it only on your own
> machine, with the provided `docker compose` setup (bound to `127.0.0.1`). Never
> deploy it. See [SECURITY.md](SECURITY.md).

Companion repository to the report *From Code to Deployment: Integrating Cybersecurity
into Web, Mobile and AI-Enabled Development*. It shows the report's recommendations on
one small Flask application:

- `app/vulnerable/`: a "Notes and Data Import" app with ten deliberate flaws (before).
- `app/secure/`: the same app with every flaw fixed (after), in commits named
  `fix(SWA-ID): ...` (one per flaw, plus a follow-up for SWA-ATHZ-01 and SWA-SUPP-01).
  `diff -r app/vulnerable app/secure` shows only security changes.
- Static, dependency, secret and dynamic testing with well-known tools, manual code
  review, and security regression tests that fail before and pass after.
- The raw tool output for both versions is committed in [`evidence/`](evidence/).

## Quick start

Needs Docker (with Compose) and bash (Git Bash on Windows).

```bash
git clone https://github.com/wylan24/secure-webapp-testing-lab.git && cd secure-webapp-testing-lab
docker compose up -d --build --wait      # vulnerable: http://127.0.0.1:8001  secure: https://127.0.0.1:8002
bash scripts/run-all.sh                  # every tool, both apps -> evidence/ and evidence/SUMMARY.md
```

Log in as `alice` / `alice-password-1` or `bob` / `bob-password-1` (fake test
accounts). The secure app uses a self-signed certificate; your browser will warn.
`SKIP_ZAP_FULL=1 bash scripts/run-all.sh` skips the slow authenticated active scan.
`docker compose down` stops everything.

## Results

Final evidence run: 2026-12-10, commit `1328761`, all tools run inside Docker on Windows 11 (Docker Desktop).

**Findings per tool** (ZAP: distinct alert types; pytest: failing security tests)

| Tool | Before (app/vulnerable) | After (app/secure) |
|---|---|---|
| Semgrep | 10 (2 high, 8 medium) | 0 (0 high, 0 medium) |
| Bandit | 5 (3 high, 1 medium) | 0 (0 high, 0 medium) |
| pip-audit | 3 (3 high, 0 medium) | 0 (0 high, 0 medium) |
| OSV-Scanner | 10 (2 high, 8 medium) | 0 (0 high, 0 medium) |
| gitleaks | 0 (0 high, 0 medium) | 0 (0 high, 0 medium) |
| ZAP baseline | 6 (0 high, 3 medium) | 3 (all informational) |
| ZAP full | 17 (3 high, 3 medium) | 5 (all informational) |
| pytest | 22 failing security tests | 0 failing (25 passed) |

**Per flaw**

| ID | Flaw | Detected before by | Still detected after by | Tests before | Tests after |
|---|---|---|---|---|---|
| [SWA-INPV-01](docs/04-Test_Cases/SWA-INPV-01-SQL_Injection.md) | SQL injection in note search | Bandit, ZAP full, pytest | none | 2 failed / 0 passed | 0 failed / 2 passed |
| [SWA-INPV-02](docs/04-Test_Cases/SWA-INPV-02-Stored_XSS.md) | Stored XSS in public comments | Semgrep, ZAP full, pytest | none | 1 failed / 0 passed | 0 failed / 1 passed |
| [SWA-ATHZ-01](docs/04-Test_Cases/SWA-ATHZ-01-IDOR.md) | IDOR on `/notes/<id>` | Semgrep, pytest | none | 2 failed / 0 passed | 0 failed / 2 passed |
| [SWA-SESS-01](docs/04-Test_Cases/SWA-SESS-01-CSRF.md) | No CSRF protection | ZAP baseline, ZAP full, pytest | none | 2 failed / 0 passed | 0 failed / 2 passed |
| [SWA-CRYP-01](docs/04-Test_Cases/SWA-CRYP-01-Weak_Password_Hashing.md) | Unsalted MD5 password hashes | Bandit, Semgrep, pytest | none | 3 failed / 1 passed | 0 failed / 4 passed |
| [SWA-ATHN-01](docs/04-Test_Cases/SWA-ATHN-01-No_Login_Throttling.md) | No login throttling | pytest | none | 1 failed / 1 passed | 0 failed / 2 passed |
| [SWA-CONF-01](docs/04-Test_Cases/SWA-CONF-01-Hardcoded_Secret_and_Debug.md) | Hard-coded secret, debug mode | Bandit, Semgrep, ZAP full, pytest | none | 2 failed / 0 passed | 0 failed / 2 passed |
| [SWA-CONF-02](docs/04-Test_Cases/SWA-CONF-02-Headers_and_Cookies.md) | Missing headers / cookie flags | ZAP baseline, ZAP full, pytest | none | 5 failed / 0 passed | 0 failed / 5 passed |
| [SWA-INPV-03](docs/04-Test_Cases/SWA-INPV-03-SSRF.md) | SSRF in CSV import | Semgrep, pytest | none | 3 failed / 1 passed | 0 failed / 4 passed |
| [SWA-SUPP-01](docs/04-Test_Cases/SWA-SUPP-01-Vulnerable_Dependency.md) | Vulnerable dependency | OSV-Scanner, pip-audit, pytest | none | 1 failed / 0 passed | 0 failed / 1 passed |

Missing login throttling (SWA-ATHN-01) was found by no scanner, only by the regression test and code review. IDOR and SSRF were found only by custom Semgrep rules (written after the manual review) and the regression tests. One ZAP alert on the secure app (SQL injection on the login form) was a false positive caused by the rate limiter; it was checked by hand and is documented in [`scanners/zap/triage.md`](scanners/zap/triage.md).

Full tables, per-tool counts and links to every raw report:
[`evidence/SUMMARY.md`](evidence/SUMMARY.md).

## Test cases

| ID | Flaw | WSTG v4.2 | Top 10:2025 |
|---|---|---|---|
| [SWA-INPV-01](docs/04-Test_Cases/SWA-INPV-01-SQL_Injection.md) | SQL injection in note search | WSTG-INPV-05 | A05 |
| [SWA-INPV-02](docs/04-Test_Cases/SWA-INPV-02-Stored_XSS.md) | Stored XSS in comments | WSTG-INPV-02 | A05 |
| [SWA-ATHZ-01](docs/04-Test_Cases/SWA-ATHZ-01-IDOR.md) | IDOR on notes | WSTG-ATHZ-04 | A01 |
| [SWA-SESS-01](docs/04-Test_Cases/SWA-SESS-01-CSRF.md) | No CSRF protection | WSTG-SESS-05 | A01 |
| [SWA-CRYP-01](docs/04-Test_Cases/SWA-CRYP-01-Weak_Password_Hashing.md) | Unsalted MD5 passwords | WSTG-CRYP-04 | A04 |
| [SWA-ATHN-01](docs/04-Test_Cases/SWA-ATHN-01-No_Login_Throttling.md) | No login throttling | WSTG-ATHN-03 | A07 |
| [SWA-CONF-01](docs/04-Test_Cases/SWA-CONF-01-Hardcoded_Secret_and_Debug.md) | Hard-coded secret, debug mode | WSTG-CONF-02, ERRH-01 | A02 |
| [SWA-CONF-02](docs/04-Test_Cases/SWA-CONF-02-Headers_and_Cookies.md) | Missing headers and cookie flags | WSTG-CONF-07, SESS-02 | A02 |
| [SWA-INPV-03](docs/04-Test_Cases/SWA-INPV-03-SSRF.md) | SSRF in CSV import | WSTG-INPV-19 | A01 |
| [SWA-SUPP-01](docs/04-Test_Cases/SWA-SUPP-01-Vulnerable_Dependency.md) | Dependencies with advisories | (none) | A03 |

Mappings, ASVS 5.0 and CWE IDs: [docs/04-Test_Cases](docs/04-Test_Cases/README.md).

## Documentation

| Folder | Contents |
|---|---|
| [01 Introduction and Objectives](docs/01-Introduction_and_Objectives/README.md) | Purpose, scope, the app |
| [02 Methodology](docs/02-Methodology/README.md) | How testing was done, standards used |
| [03 Code Review](docs/03-Code_Review/README.md) | Checklist, completed manual review, AI-assisted review |
| [04 Test Cases](docs/04-Test_Cases/README.md) | One WSTG-style page per flaw |
| [05 Tools](docs/05-Tools/README.md) | Each tool, the exact command, how to read its output |
| [06 Checklists](docs/06-Checklists/pre-release-checklist.md) | Pre-release checklist by stage (Design, Code, Test, Deploy, Maintain), plus [CSV](docs/06-Checklists/checklist.csv) |
| [07 Reporting](docs/07-Reporting/README.md) | Report template following the WSTG Reporting chapter |

## Repository layout

```text
app/vulnerable/     before: intentionally vulnerable Flask app
app/secure/         after: fixed app (HTTPS, gunicorn, hashed dependency lock)
services/           datasource (approved CSV source) and internal (fake internal service)
tests/security/     pytest security regression tests, one module per test case
scanners/           custom Semgrep rules, gitleaks config, ZAP Automation Framework plan
scripts/            run-all.sh, summarise.py, build_checklist.py
evidence/           before/, after/, repo/ (raw tool output), code-review/, SUMMARY.md
docs/               01 to 07, WSTG-style documentation
.github/workflows/  security.yml: runs everything, uploads SARIF, gates the secure app
```

## Safety

- Both apps are published on `127.0.0.1` only. `datasource` and `internal` have no
  published port.
- ZAP runs on a Docker network marked `internal: true`, which contains only the two
  apps and has no route to the internet. No scan reaches an external host.
- Outbound HTTP from both apps goes to a dead proxy (lab hosts excepted), so ZAP
  payloads sent to the SSRF-vulnerable import feature cannot reach the internet.
- The pytest client refuses any target other than localhost or the compose services.
- Every secret is fake and starts with `FAKE-DEMO-`. The only gitleaks allowlist entry
  is the deliberate demo secret, with a comment explaining why
  ([`.gitleaks.toml`](.gitleaks.toml)).

## Known limitations

- **One run, one machine.** The evidence comes from one run on Windows with Docker
  Desktop. The Semgrep registry rulesets (`p/owasp-top-ten`, `p/python`, `p/flask`) are
  fetched at run time and change over time, so counts may differ on a later run.
- **Scanner coverage.** ZAP's SSRF rule is not in the 2.17.1 image, and ZAP scans as one
  user, so it cannot find IDOR. No tool here tests brute-force protection.
- **gitleaks did not flag the demo secret** with its default rules. The allowlist entry
  exists but was not needed in this run (see SWA-CONF-01).
- **Residual risks in the secure app** (accepted for a local lab, documented in the
  test case pages and the AI-assisted review): DNS rebinding window in the importer's
  allowlist check; username enumeration on `/register` ("That username is taken.");
  the login limiter keeps counters in process memory and does not handle a reverse
  proxy; the TLS key is generated into the image.
- **CodeQL** runs only in GitHub Actions, so its results are not in `evidence/`. It
  found a full-SSRF weakness in the secure importer that no other tool reported; that
  was fixed, and the remaining partial-SSRF result is accepted in
  [`scanners/codeql/triage.md`](scanners/codeql/triage.md).
- **SWA-AI-01** (AI output rendered as HTML, optional) is not implemented.
- The report itself (`.docx`) is not in this repository; see [`docs/report/`](docs/report/).

## CI

[`.github/workflows/security.yml`](.github/workflows/security.yml) runs
`scripts/run-all.sh` on every push and pull request (the ZAP active scan on manual
dispatch), uploads the evidence as an artifact and SARIF to code scanning, and fails
if the secure app has any high or medium finding, any failing security test, or if
gitleaks finds a secret in the Git history. Findings on the vulnerable app are
expected and never fail the build. A CodeQL job runs as well and fails the build on any
CodeQL result in `app/secure/` that is not accepted in `scanners/codeql/triage.md`.

## Licence

Code: [MIT](LICENSE). Documentation (`docs/`, Markdown files): [CC BY-SA 4.0](LICENSE-docs).
