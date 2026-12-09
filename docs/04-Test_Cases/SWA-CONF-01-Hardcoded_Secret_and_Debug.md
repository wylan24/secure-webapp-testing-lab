# SWA-CONF-01 Hard-coded Secret Key and Debug Mode

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-CONF-01 | [WSTG-CONF-02](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration), [WSTG-ERRH-01](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling) | A02 Security Misconfiguration | V13.3.1, V13.4.2, V16.5.1 | CWE-798, CWE-489 |

## Summary

Two configuration flaws:

1. The Flask `secret_key` that signs the session cookie is written in the source. Anyone
   who has the source (public repository, leaked image) can sign their own cookie with
   `user_id=3` and is logged in as admin.
2. The container runs the Flask development server with `--debug`. An unhandled error
   shows a full traceback with source code and file paths, and the interactive
   Werkzeug debugger.

The value is fake (`FAKE-DEMO-SECRET-...`) and is the only entry in the gitleaks
allowlist; see [`.gitleaks.toml`](../../.gitleaks.toml).

## Test Objectives

- Find secrets in source and configuration.
- Trigger an error and check what the user sees.
- Check which server and mode the app runs in.

## Vulnerable code (before)

[`app/vulnerable/app.py:20`](../../app/vulnerable/app.py#L20), [`:227`](../../app/vulnerable/app.py#L227),
[`app/vulnerable/Dockerfile:9`](../../app/vulnerable/Dockerfile#L9)

```python
app.secret_key = "FAKE-DEMO-SECRET-flask-session-key-0123456789abcdef"
...
app.run(..., debug=True)
```
```dockerfile
CMD ["python", "-m", "flask", "--app", "app", "run", "--debug", "--host", "0.0.0.0", "--port", "8000"]
```

## How to Test

**Static.** Bandit B105 (hard-coded password string) and B201 (`app.run(debug=True)`),
the Semgrep registry rule for Flask debug mode, and gitleaks, which looks for secrets
by pattern and entropy. See Evidence for which of them actually fired.

**Dynamic.** Post `http://[invalid` to `/import`: on app/vulnerable the URL parser
raises an unhandled exception and the debugger page is returned. Forge a cookie with
the leaked key (`itsdangerous`, same as Flask) and open `/`.

**Manual.** Code review checklist items E1, E2 and E4.

## Evidence


Final evidence run of 2026-12-09, commit `89ff5a3` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| Semgrep | missing-user (high), `app/vulnerable/Dockerfile:9`<br>debug-enabled (medium), `app/vulnerable/app.py:227` | nothing reported | [before](../../evidence/before/semgrep/semgrep.sarif), [after](../../evidence/after/semgrep/semgrep.sarif) |
| Bandit | B105:hardcoded_password_string (low), `app/vulnerable/app.py:20`<br>B201:flask_debug_true (high), `app/vulnerable/app.py:227` | nothing reported | [before](../../evidence/before/bandit/bandit.txt), [after](../../evidence/after/bandit/bandit.txt) |
| ZAP full | 90022: Application Error Disclosure (low) | nothing reported | [before](../../evidence/before/zap-full/zap-full.html), [after](../../evidence/after/zap-full/zap-full.html) |
| pytest | 2 failed, 0 passed | 0 failed, 2 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

- **gitleaks reported nothing** (default rules, no allowlist). The demo key matches no
  provider-specific pattern and was not caught by the generic rules in v8.30.1. The
  allowlist entry in `.gitleaks.toml` is kept so that a future rule update does not
  fail CI on the deliberate demo value, but in this run it was not needed.
- Bandit B105 found the key because the variable is called `secret_key`; renaming
  it would hide it from Bandit too. Secret scanning by pattern is a safety net, not a
  guarantee.
- ZAP reported only "Application Error Disclosure" (low) and did not identify the
  Werkzeug debugger. Semgrep's `missing-user` rule flagged that the container runs as
  root.

## Remediation

The key comes from the `SECRET_KEY` environment variable, or a random 32-byte value if
it is not set (sessions then end at restart, which is safe). The container runs
gunicorn as a non-root user, and 404/500 errors render a generic page; details go to
the server log. Fix commit [`7649d1e`](../../../../commit/7649d1e).

[`app/secure/app.py:24`](../../app/secure/app.py#L24), [`:71-79`](../../app/secure/app.py#L71-L79),
[`app/secure/Dockerfile`](../../app/secure/Dockerfile)

```python
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

@app.errorhandler(500)
def server_error(_exc):
    app.logger.exception("Unhandled error")
    return render_template("error.html", message="Something went wrong."), 500
```

## Verification

[`tests/security/test_swa_conf_01_secret_and_debug.py`](../../tests/security/test_swa_conf_01_secret_and_debug.py)
forges an admin session with the leaked key and triggers an error. Both fail on
app/vulnerable and pass on app/secure.

During the first Docker run the forging test passed on app/vulnerable by mistake:
the `requests` cookie jar does not send a cookie to a host name without a dot (the
compose service name `vulnerable`). The test now sends the cookie header directly
(commit [`c5fb4f9`](../../../../commit/c5fb4f9)). This is a reminder to check that a
security test can fail before trusting a pass.

## Tools

Bandit, Semgrep, pytest. gitleaks: see the note in Evidence.

## References

- OWASP WSTG v4.2, [Test Application Platform Configuration](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration)
- OWASP WSTG v4.2, [Testing for Improper Error Handling](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling)
- [OWASP Top 10:2025 A02 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html), [CWE-489](https://cwe.mitre.org/data/definitions/489.html)
