# Manual Source Code Review Checklist

Based on the OWASP Code Review Guide v2 and OWASP ASVS 5.0. Use it on every pull
request that touches request handling, data access, authentication, templates,
configuration or dependencies. Each item is a yes/no question; a "no" is a finding.

How to use:

1. Read the diff, then the full function around each change.
2. Trace every value that comes from the request (`request.args`, `request.form`,
   headers, cookies, uploaded files, URLs) to where it is used.
3. Answer each question below. Record findings with file, line, risk and fix
   (see [`completed-review-vulnerable-app.md`](completed-review-vulnerable-app.md)).
4. Run the tools in [`05-Tools`](../05-Tools/README.md) and confirm or reject each
   tool finding by reading the code. Tools do not replace this step.

## A. Input handling and injection (ASVS V1)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| A1 | Does every SQL statement use bound parameters (`?` placeholders) or an ORM, never string formatting, `+`, `%` or f-strings with request data? | V1.2.4 | SWA-INPV-01 |
| A2 | Are table/column names that come from users checked against a fixed allowlist? | V1.2.4 | SWA-INPV-01 |
| A3 | Is template autoescaping on, and is there no `|safe`, `Markup()` or `{% autoescape false %}` on data that a user (or a model) can influence? | V1.2.1 | SWA-INPV-02, SWA-AI-01 |
| A4 | Is any HTML that must be rendered passed through an allowlist sanitiser (e.g. nh3)? | V1.3.1 | SWA-AI-01 (not implemented) |
| A5 | Before the server calls a URL it got from a user: is scheme, host and port checked against an allowlist, are loopback/private/link-local addresses refused, are redirects off, are there timeouts and a size limit? | V1.3.6, V15.3.2 | SWA-INPV-03 |
| A6 | Are error messages free of fetched content, SQL, stack traces and file paths? | V16.5.1 | SWA-CONF-01, SWA-INPV-03 |

## B. Authentication (ASVS V6, V11)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| B1 | Are passwords stored with an approved password hashing function (Argon2id, scrypt, bcrypt, PBKDF2) with a per-password salt, never MD5/SHA-x alone? | V11.4.2 | SWA-CRYP-01 |
| B2 | Is the password check constant-time and does an unknown user take the same time as a wrong password? | V6.3.8 | SWA-ATHN-01 |
| B3 | Are failed logins rate-limited per account and per client, in a way that does not let an attacker lock users out for long? | V6.3.1, V6.1.1 | SWA-ATHN-01 |
| B4 | Is the same error shown for "unknown user" and "wrong password"? | V6.3.8 | SWA-ATHN-01 |
| B5 | Is a minimum password length enforced? | V6.2.1 | — |

## C. Authorisation (ASVS V8)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| C1 | Does every route that reads, changes or deletes a per-user record check that the current user owns it (or has an explicit permission)? | V8.2.2 | SWA-ATHZ-01 |
| C2 | Is the ownership check in the data query itself (`WHERE id = ? AND owner_id = ?`) rather than only in the template or UI? | V8.2.2 | SWA-ATHZ-01 |
| C3 | Do "not yours" and "does not exist" give the same response, so ids cannot be enumerated? | V8.2.2 | SWA-ATHZ-01 |
| C4 | Is every non-public route protected by a login check? | V8.2.1 | — |

## D. Session management and CSRF (ASVS V3, V7)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| D1 | Does every state-changing request (POST/PUT/PATCH/DELETE) require an anti-CSRF token, and are state changes never done with GET? | V3.5.1, V3.5.3 | SWA-SESS-01 |
| D2 | Is the session cookie `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, and does it use the `__Host-` prefix? | V3.3.1–V3.3.4 | SWA-CONF-02 |
| D3 | Is the session renewed at login (`session.clear()` before setting the user)? | V7.2.4 | — |

## E. Configuration and secrets (ASVS V13, V3.4)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| E1 | Are there no secrets (keys, passwords, tokens) in source code, Dockerfiles or compose files? Are they read from the environment or a secrets manager? | V13.3.1 | SWA-CONF-01 |
| E2 | Is debug mode off and is a production server (gunicorn) used, running as a non-root user? | V13.4.2 | SWA-CONF-01 |
| E3 | Are CSP (with `object-src 'none'`, `base-uri`, `frame-ancestors`), HSTS, `X-Content-Type-Options: nosniff` and a Referrer-Policy set on every response? | V3.4.1, V3.4.3, V3.4.4, V3.4.5 | SWA-CONF-02 |
| E4 | Are generic error pages used for 404/500, with details only in server logs? | V16.5.1, V13.4 | SWA-CONF-01 |

## F. Dependencies (ASVS V15)

| # | Question | ASVS 5.0 | Test case |
|---|---|---|---|
| F1 | Are all dependencies pinned to exact versions? | V15.2.1 | SWA-SUPP-01 |
| F2 | Does pip-audit / OSV-Scanner report no known vulnerability for the pinned versions? | V15.2.1 | SWA-SUPP-01 |
| F3 | Is every new dependency needed, maintained and from the official index? | V15.1.1 | SWA-SUPP-01 |

## References

- OWASP Code Review Guide v2: https://owasp.org/www-project-code-review-guide/
- OWASP ASVS 5.0: https://github.com/OWASP/ASVS/tree/master/5.0/en
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
