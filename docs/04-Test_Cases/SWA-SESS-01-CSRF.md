# SWA-SESS-01 No Cross-Site Request Forgery Protection

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-SESS-01 | [WSTG-SESS-05](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery) | A01 Broken Access Control | V3.5.1, V3.3.2 | CWE-352 |

## Summary

No POST endpoint in app/vulnerable checks that the request came from the app's own
form. A page on another site can make a logged-in user's browser create or edit notes,
post comments, start an import (which, with SWA-INPV-03, reaches internal hosts) or log
out. The session cookie has no SameSite attribute, so the browser sends it on
cross-site requests.

## Test Objectives

- List state-changing requests.
- Check whether each one needs a value an attacker's page cannot know or read.
- Show that a cross-site request succeeds.

## Vulnerable code (before)

There is no single line: protection is absent. Forms such as
[`app/vulnerable/templates/note_form.html`](../../app/vulnerable/templates/note_form.html)
have no token, and the session cookie is set with
[`SESSION_COOKIE_SAMESITE=None` (`app.py:28`)](../../app/vulnerable/app.py#L28).

## How to Test

**Static.** Check whether the framework's CSRF protection (`CSRFProtect`,
`csrf_token()`) is present. Bandit and the Semgrep registry rules did not report the
missing protection in our runs; a Flask app without Flask-WTF has nothing for a
pattern rule to match.

**Dynamic.** As alice, open an HTML page served from another origin with:

```html
<form action="http://127.0.0.1:8001/comments" method="post">
  <input name="body" value="posted by CSRF">
</form><script>document.forms[0].submit()</script>
```

ZAP's passive rule 10202 (Absence of Anti-CSRF Tokens) reports forms without a token.

**Manual.** Code review checklist item D1.

## Evidence


Final evidence run of 2026-12-10, commit `1328761` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| ZAP baseline | 10202: Absence of Anti-CSRF Tokens (medium) | nothing reported | [before](../../evidence/before/zap-baseline/zap-baseline.html), [after](../../evidence/after/zap-baseline/zap-baseline.html) |
| ZAP full | 10202: Absence of Anti-CSRF Tokens (medium) | nothing reported | [before](../../evidence/before/zap-full/zap-full.html), [after](../../evidence/after/zap-full/zap-full.html) |
| pytest | 2 failed, 0 passed | 0 failed, 2 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

ZAP rule 10202 is a passive check: it reports forms that have no token-like field. It
does not show that a forged request is accepted; the regression tests do. No static
tool reported the missing protection.

## Remediation

Flask-WTF `CSRFProtect` requires a per-session token on every POST, and each form
includes it. `SameSite=Lax` on the cookie (SWA-CONF-02) is a second layer. Logout is a
POST so it is covered too. Fix commit [`39fc52e`](../../../../commit/39fc52e).

[`app/secure/app.py:55`](../../app/secure/app.py#L55), every form:

```python
csrf = CSRFProtect(app)
```
```html
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

Flask-WTF also checks the `Referer` on HTTPS. That is why the secure app uses
`Referrer-Policy: same-origin` and not `no-referrer`: with `no-referrer`, every form
post failed with HTTP 400 during development.

## Verification

[`tests/security/test_swa_sess_01_csrf.py`](../../tests/security/test_swa_sess_01_csrf.py)
posts a comment and a note as alice without a token and with a foreign `Origin` and
`Referer`. It fails on app/vulnerable (302, content stored) and passes on
app/secure (400, nothing stored).

## Tools

ZAP (passive rule 10202), pytest, manual review. SAST: not detected.

## References

- OWASP WSTG v4.2, [Testing for Cross Site Request Forgery](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery)
- [OWASP Top 10:2025 A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)
