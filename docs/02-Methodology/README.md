# 2. Methodology

No single technique finds every flaw. This repository combines four, and the evidence
in [`evidence/SUMMARY.md`](../../evidence/SUMMARY.md) shows where each one succeeds and
where it misses.

## 2.1 The four techniques

| Technique | What it looks at | Good at | Weak at | Tools here |
|---|---|---|---|---|
| **SAST** (static application security testing) | Source code, without running it | Injection sinks, dangerous functions, hard-coded secrets, debug flags. Runs early and fast, points to file and line. | Business logic (who may edit what), runtime configuration, anything that depends on data flow it cannot see. False positives. | Semgrep, Bandit, CodeQL (CI, optional) |
| **SCA** (software composition analysis) | Dependency manifests | Known vulnerabilities (CVE/GHSA/PYSEC) in third-party packages | Vulnerabilities in your own code; unpublished issues; whether the vulnerable function is actually used | pip-audit, OSV-Scanner |
| **Secret scanning** | Files and Git history | Keys, tokens, passwords committed by mistake | Secrets that do not match a known pattern | gitleaks |
| **DAST** (dynamic application security testing) | The running application, over HTTP | Missing headers, cookie flags, reflected/stored injection that shows in responses, server errors, SSRF if it can be observed | Code it never reaches; authorisation logic unless it is told who owns what; it does not point to a line of code | OWASP ZAP (baseline + authenticated active scan) |
| **Manual code review** | Source code, by a person | Authorisation, logic flaws, design problems, confirming or rejecting tool findings | Slow, depends on the reviewer, does not scale | Checklist in [`03-Code_Review`](../03-Code_Review/) |
| **Security regression tests** | The running application, with targeted requests | Proving a specific flaw is present or fixed; stopping it from coming back | Only tests what someone thought to write | pytest + requests in `tests/security/` |

The regression tests are the strongest proof in this repository: each one fails
against the vulnerable app and passes against the secure app.

## 2.2 When to use each

| Lifecycle stage | Activity | Technique |
|---|---|---|
| Design | Threat model, choose framework defaults (autoescaping, CSRF, ORM/parameterised queries) | Manual review of the design |
| Code | IDE and pre-commit checks, peer review of every change | SAST, secret scanning, manual code review |
| Build / CI | Every push and pull request | SAST, SCA, secret scanning, regression tests, DAST baseline |
| Test / pre-release | Authenticated scan of a test deployment | DAST active scan, manual testing with WSTG test cases |
| Deploy | Configuration review (debug off, secrets from environment, headers, TLS) | DAST baseline against the deployed config, checklist |
| Maintain | New advisories against existing dependencies | SCA on a schedule, re-run regression tests |

## 2.3 Lifecycle diagram

```mermaid
flowchart LR
    D[Design<br/>threat model,<br/>secure defaults] --> C[Code<br/>SAST, secrets,<br/>code review]
    C --> B[Build / CI<br/>SAST, SCA, secrets,<br/>regression tests,<br/>ZAP baseline]
    B --> T[Test<br/>authenticated<br/>ZAP active scan,<br/>manual WSTG tests]
    T --> R[Release / Deploy<br/>config review,<br/>checklist sign-off]
    R --> M[Maintain<br/>scheduled SCA,<br/>re-test]
    M -->|new advisory or<br/>new feature| C
    B -->|finding| C
    T -->|finding| C
```

## 2.4 How a test case is run in this repository

1. **Static:** run the tool against `app/vulnerable/`, note the finding and its
   file and line.
2. **Dynamic:** start both apps with `docker compose up -d`, run ZAP and the
   regression tests against `127.0.0.1:8001` (vulnerable) and `127.0.0.1:8002` (secure).
3. **Manual:** follow the review step in the test case page.
4. **Fix:** see the fix commit referenced in the test case.
5. **Verify:** re-run the same tools against `app/secure/`. The finding must be gone
   and the regression test must pass.

`scripts/run-all.sh` runs steps 1, 2 and 5 for every test case and writes the
results to `evidence/before/` and `evidence/after/`.

## 2.5 Severity

Findings use the tool's own severity in the raw evidence. The test case pages and the
report template use the OWASP Risk Rating Methodology (likelihood x impact) to give a
single rating of Critical, High, Medium, Low or Informational.
