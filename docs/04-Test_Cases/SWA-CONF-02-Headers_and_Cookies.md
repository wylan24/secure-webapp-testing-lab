# SWA-CONF-02 Missing Security Headers and Cookie Flags

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-CONF-02 | [WSTG-CONF-07](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security), [WSTG-SESS-02](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes) | A02 Security Misconfiguration | V3.4.1, V3.4.3, V3.4.4, V3.4.5, V3.3.1, V3.3.2, V3.3.3, V3.3.4 | CWE-693, CWE-614, CWE-1004, CWE-1275 |

## Summary

app/vulnerable serves plain HTTP with no browser security headers, and its session
cookie is readable by JavaScript, sent over HTTP and sent on cross-site requests. These
do not cause a breach on their own; they remove the layers that limit XSS, CSRF,
clickjacking and cookie theft on the network.

## Test Objectives

- Check response headers: CSP, HSTS, X-Content-Type-Options, framing control,
  Referrer-Policy.
- Check the session cookie attributes: Secure, HttpOnly, SameSite, prefix.
- Check that the app is served over HTTPS.

## Vulnerable code (before)

[`app/vulnerable/app.py:26-28`](../../app/vulnerable/app.py#L26-L28), [`:36-40`](../../app/vulnerable/app.py#L36-L40)

```python
SESSION_COOKIE_HTTPONLY=False,
SESSION_COOKIE_SECURE=False,
SESSION_COOKIE_SAMESITE=None,
```

The `after_request` hook adds no headers.

## How to Test

**Static.** Look for cookie settings and a header hook. Semgrep's Flask rules flag
some insecure cookie settings; missing headers are not visible to SAST.

**Dynamic.** `curl -sI http://127.0.0.1:8001/login` (and `curl -skI https://127.0.0.1:8002/login`)
and read the headers. ZAP's passive rules check CSP (10038), framing (10020),
X-Content-Type-Options (10021), cookie flags (10010 HttpOnly, 10011 Secure, 10054
SameSite) and HSTS (10035, HTTPS only).

**Manual.** Code review checklist items D2 and E3.

## Evidence


Final evidence run of 2026-12-10, commit `1328761` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| ZAP baseline | 10038: Content Security Policy (CSP) Header Not Set (medium)<br>10020: Missing Anti-clickjacking Header (medium)<br>10021: X-Content-Type-Options Header Missing (low) | nothing reported | [before](../../evidence/before/zap-baseline/zap-baseline.html), [after](../../evidence/after/zap-baseline/zap-baseline.html) |
| ZAP full | 10038: Content Security Policy (CSP) Header Not Set (medium)<br>10020: Missing Anti-clickjacking Header (medium)<br>10010: Cookie No HttpOnly Flag (low)<br>10054: Cookie without SameSite Attribute (low)<br>10021: X-Content-Type-Options Header Missing (low) | nothing reported | [before](../../evidence/before/zap-full/zap-full.html), [after](../../evidence/after/zap-full/zap-full.html) |
| pytest | 5 failed, 0 passed | 0 failed, 5 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

The baseline scan is not logged in, so it saw no session cookie; the cookie flags
appear only in the authenticated scan. ZAP did not report HSTS for the vulnerable app
because it is served over plain HTTP, where HSTS does not apply; the regression test
`test_served_over_https` covers that. Static tools reported nothing here.

## Remediation

Fix commit [`abfbd3c`](../../../../commit/abfbd3c).
[`app/secure/app.py:31-53`](../../app/secure/app.py#L31-L53), [`:87-93`](../../app/secure/app.py#L87-L93)

```python
SESSION_COOKIE_NAME="__Host-session",   # Secure, Path=/, no Domain
SESSION_COOKIE_HTTPONLY=True,
SESSION_COOKIE_SECURE=True,
SESSION_COOKIE_SAMESITE="Lax",
...
"Content-Security-Policy": "default-src 'self'; script-src 'self'; ... frame-ancestors 'none'; form-action 'self'",
"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
"X-Content-Type-Options": "nosniff",
"X-Frame-Options": "DENY",
"Referrer-Policy": "same-origin",
```

Pages also get `Cache-Control: no-store` because they show private notes. The
container serves HTTPS with a self-signed certificate made at build time; in
production, TLS would use a CA-issued certificate, often at a reverse proxy.

## Verification

[`tests/security/test_swa_conf_02_headers_and_cookies.py`](../../tests/security/test_swa_conf_02_headers_and_cookies.py)
checks CSP, HSTS, nosniff and framing, cookie flags and HTTPS. All five fail on
app/vulnerable and pass on app/secure.

## Tools

ZAP baseline, pytest. SAST: partly (cookie flags only).

## References

- OWASP WSTG v4.2, [Test HTTP Strict Transport Security](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security)
- OWASP WSTG v4.2, [Testing for Cookies Attributes](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes)
- [OWASP Top 10:2025 A02 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [CWE-614](https://cwe.mitre.org/data/definitions/614.html), [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html), [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)
