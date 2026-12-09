# Pre-release Security Checklist

Generated from [`checklist.csv`](checklist.csv) by `scripts/build_checklist.py`; edit the CSV, not this file.

Every item is a yes/no question with the tool, test or evidence that proves the answer. A release needs **yes** (or a written, approved reason for **n.a.**) on every item. Items are grouped by lifecycle stage, matching Section 11 of the report.

## Design

| | ID | Check | Proof | Test case | ASVS 5.0 |
|---|---|---|---|---|---|
| [ ] | DES-01 | Is there a short threat model listing assets (notes; credentials; internal services) and who may access each? | Design review document | All | V15.1 |
| [ ] | DES-02 | Does the chosen framework autoescape templates and is the team told never to use \|safe on user or model output? | Code review checklist A3; Semgrep swa-jinja-safe-filter | SWA-INPV-02 | V1.2.1 |
| [ ] | DES-03 | Is data access done only through parameterised queries or an ORM? | Code review checklist A1; Bandit B608 | SWA-INPV-01 | V1.2.4 |
| [ ] | DES-04 | Is every per-user record looked up together with its owner (WHERE id = ? AND owner_id = ?)? | Code review checklist C1-C2; Semgrep swa-note-query-without-owner-check | SWA-ATHZ-01 | V8.2.2 |
| [ ] | DES-05 | Is there an approved list of outbound destinations for any feature that fetches a URL? | IMPORT_ALLOWED_ORIGINS documented; code review A5 | SWA-INPV-03 | V13.2.4 |

## Code

| | ID | Check | Proof | Test case | ASVS 5.0 |
|---|---|---|---|---|---|
| [ ] | CODE-01 | Do all state-changing forms and endpoints require a CSRF token? | tests/security/test_swa_sess_01_csrf.py; ZAP alert 10202 | SWA-SESS-01 | V3.5.1 |
| [ ] | CODE-02 | Are passwords hashed with scrypt/Argon2id/bcrypt/PBKDF2 with a salt? | tests/security/test_swa_cryp_01_password_hashing.py; Bandit B324 | SWA-CRYP-01 | V11.4.2 |
| [ ] | CODE-03 | Are failed logins rate-limited per account and per IP? | tests/security/test_swa_athn_01_login_throttling.py | SWA-ATHN-01 | V6.3.1 |
| [ ] | CODE-04 | Do unknown user and wrong password give the same message and similar response time? | Code review checklist B2/B4 | SWA-ATHN-01 | V6.3.8 |
| [ ] | CODE-05 | Is there no secret in source code; Dockerfiles or compose files? | gitleaks (evidence/repo/gitleaks-history.sarif); Bandit B105 | SWA-CONF-01 | V13.3.1 |
| [ ] | CODE-06 | Does the URL importer validate scheme/host/port; block loopback/link-local; refuse redirects; set timeouts and a size cap; and never echo fetched content? | tests/security/test_swa_inpv_03_ssrf.py; Semgrep swa-outbound-request-without-ssrf-controls | SWA-INPV-03 | V1.3.6 |
| [ ] | CODE-07 | Has every pull request been reviewed by a second person using the code review checklist? | Pull request approvals | All |  |

## Test

| | ID | Check | Proof | Test case | ASVS 5.0 |
|---|---|---|---|---|---|
| [ ] | TEST-01 | Does Semgrep (registry + custom rules) report no ERROR/WARNING finding on the release candidate? | evidence/after/semgrep/semgrep.sarif | All |  |
| [ ] | TEST-02 | Does Bandit report no medium/high finding? | evidence/after/bandit/bandit.sarif | All |  |
| [ ] | TEST-03 | Do all security regression tests pass against the release candidate? | evidence/after/pytest/junit.xml | All |  |
| [ ] | TEST-04 | Does the ZAP baseline scan report no high/medium alert? | evidence/after/zap-baseline/zap-baseline.html | SWA-CONF-02 |  |
| [ ] | TEST-05 | Has an authenticated ZAP active scan been run and every high/medium alert fixed or triaged in writing? | evidence/after/zap-full/zap-full.html | All |  |
| [ ] | TEST-06 | Has IDOR been tested manually with two accounts (WSTG-ATHZ-04)? | tests/security/test_swa_athz_01_idor.py; manual test | SWA-ATHZ-01 | V8.2.2 |

## Deploy

| | ID | Check | Proof | Test case | ASVS 5.0 |
|---|---|---|---|---|---|
| [ ] | DEP-01 | Is debug mode off and the app served by a production WSGI server as a non-root user? | tests/security/test_swa_conf_01_secret_and_debug.py; Semgrep missing-user | SWA-CONF-01 | V13.4.2 |
| [ ] | DEP-02 | Is the secret key injected from the environment or a secrets manager? | Deployment configuration review | SWA-CONF-01 | V13.3.1 |
| [ ] | DEP-03 | Is the app served only over HTTPS with HSTS (max-age >= 31536000)? | tests/security/test_swa_conf_02_headers_and_cookies.py | SWA-CONF-02 | V3.4.1 |
| [ ] | DEP-04 | Are CSP; X-Content-Type-Options; X-Frame-Options/frame-ancestors and Referrer-Policy present on every response? | tests/security/test_swa_conf_02_headers_and_cookies.py; ZAP baseline | SWA-CONF-02 | V3.4.3; V3.4.4 |
| [ ] | DEP-05 | Is the session cookie Secure; HttpOnly; SameSite=Lax/Strict with the __Host- prefix? | tests/security/test_swa_conf_02_headers_and_cookies.py | SWA-CONF-02 | V3.3.1-V3.3.4 |
| [ ] | DEP-06 | Are error pages generic (no stack trace; file paths or framework versions)? | tests/security/test_swa_conf_01_secret_and_debug.py | SWA-CONF-01 | V16.5.1 |
| [ ] | DEP-07 | Are services that need no public access (data sources; internal APIs) unreachable from outside? | docker-compose.yml review (only 127.0.0.1 port bindings) | SWA-INPV-03 | V13.2.5 |

## Maintain

| | ID | Check | Proof | Test case | ASVS 5.0 |
|---|---|---|---|---|---|
| [ ] | MNT-01 | Do pip-audit and OSV-Scanner report no known vulnerability in pinned dependencies? | evidence/after/pip-audit/pip-audit.json; evidence/after/osv-scanner/osv-scanner.sarif | SWA-SUPP-01 | V15.2.1 |
| [ ] | MNT-02 | Is the security workflow running on every push and pull request and failing on new high/medium findings? | .github/workflows/security.yml run history | All |  |
| [ ] | MNT-03 | Is there a schedule for re-running SCA and updating dependencies (e.g. weekly)? | Dependabot or scheduled workflow | SWA-SUPP-01 | V15.1.1 |
| [ ] | MNT-04 | Are dependencies pinned (ideally with hashes) so builds are reproducible? | requirements.txt review | SWA-SUPP-01 | V15.2.1 |
| [ ] | MNT-05 | Is every new flaw found in production added as a regression test? | tests/security/ history | All |  |

Sign-off: ____________________  Date: __________
