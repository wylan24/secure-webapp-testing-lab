# ZAP alert triage (secure app)

Alerts marked as false positive by the `alertFilter` job in
[`automation.yaml`](automation.yaml). Each entry says what ZAP reported, how it was
checked by hand, and why it is not a vulnerability. Filters apply only to
`https://secure:8000`, never to the vulnerable app.

## 40018 SQL Injection on `POST /login` (username, password) and `POST /import` (url)

**Reported** (run of 2026-12-09, ZAP 2.17.1, authenticated active scan): High, three
instances. ZAP's boolean-based check got different pages for "true" and "false"
payloads, e.g. `alice' OR '1'='1' -- ` and `https://zap.example.com OR 1=1`.

**Checked by hand** against `https://127.0.0.1:8002`:

| Request | Result |
|---|---|
| Login with `alice' OR '1'='1' -- `, `alice' AND '1'='2' -- ` (fresh session each) | 401 every time, never logged in |
| 7 wrong logins in a row for one username | `401 401 401 401 401 429 429` |
| Import `https://zap.example.com AND 1=1`, `... OR 1=1`, `https://zap.example.com` | 400, "This URL is not an approved data source.", identical pages once the payload is removed |

**Why it is a false positive.**

- `/login` uses a parameterised query (`SELECT * FROM users WHERE username = ?`).
  The page changes because the login rate limiter (SWA-ATHN-01) answers HTTP 429
  after five failures, so ZAP compared a 401 page with a 429 page.
- `/import` never puts the URL into SQL; the URL is rejected by the allowlist before
  any network or database access. The difference ZAP saw is most likely session
  state during the scan (re-authentication). Repeating the requests by hand gives
  identical pages.
- The security regression tests for SQL injection
  (`tests/security/test_swa_inpv_01_sql_injection.py`) pass against the secure app,
  and Semgrep and Bandit report no SQL built from strings in `app/secure`.

**Lesson.** A security control (rate limiting) can make a DAST tool report a
vulnerability. Every scanner finding has to be confirmed before it is accepted or
dismissed, and a dismissal should be written down like this one.
