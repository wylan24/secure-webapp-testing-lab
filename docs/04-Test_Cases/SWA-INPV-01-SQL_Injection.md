# SWA-INPV-01 SQL Injection in Note Search

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-INPV-01 | [WSTG-INPV-05](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection) | A05 Injection | V1.2.4 | CWE-89 |

## Summary

`GET /search?q=...` builds its SQL statement by pasting the search text into the query
string. A logged-in user can change the statement, read every user's password hash
and read other users' notes.

## Test Objectives

- Find where user input reaches a SQL statement.
- Confirm that input can change the statement (not only the data).
- Show the impact: data from other users and from other tables.

## Vulnerable code (before)

[`app/vulnerable/app.py:173-177`](../../app/vulnerable/app.py#L173-L177)

```python
sql = (
    "SELECT id, title, body FROM notes "
    f"WHERE owner_id = {g.user['id']} AND title LIKE '%{q}%'"
)
results = db.get_db().execute(sql).fetchall()
```

## How to Test

**Static.** Look for SQL built with f-strings, `%` or `+` and passed to `execute()`.
Bandit rule B608 (`hardcoded_sql_expressions`) flags it, with low confidence. The
Semgrep registry rulesets used here (`p/owasp-top-ten`, `p/python`, `p/flask`) did not
flag this line in our runs; we did not add a custom rule for it, so the gap stays
visible in the evidence.

**Dynamic.** Log in as `bob` and search for:

| Payload | Result on app/vulnerable |
|---|---|
| `' OR 1=1 --` | Returns every user's notes, including alice's `FAKE-DEMO-PRIVATE-NOTE`. |
| `' UNION SELECT id, username, password_hash FROM users --` | Lists every username with its MD5 hash. |

ZAP's active SQL injection rule (40018) tests this page during the authenticated scan.

**Manual.** Code review checklist item A1 (queries are parameterised).

## Evidence


Final evidence run of 2026-12-10, commit `1328761` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| Bandit | B608:hardcoded_sql_expressions (medium), `app/vulnerable/app.py:174` | nothing reported | [before](../../evidence/before/bandit/bandit.txt), [after](../../evidence/after/bandit/bandit.txt) |
| ZAP full | 40018: SQL Injection (high) | nothing reported | [before](../../evidence/before/zap-full/zap-full.html), [after](../../evidence/after/zap-full/zap-full.html) |
| pytest | 2 failed, 0 passed | 0 failed, 2 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

Bandit rates B608 medium severity with **low** confidence. The Semgrep registry
rules reported nothing for this flaw. ZAP found it only in the authenticated active
scan (`GET /search?q='`); the baseline scan is not logged in and `/search` needs a
login. The same ZAP rule raised a false positive on the secure app's login form,
caused by the rate limiter; see [`scanners/zap/triage.md`](../../scanners/zap/triage.md).

## Remediation

Use a parameterised query. The database driver sends `q` as data, so quotes in it
cannot change the statement. Fix commit [`daba78c`](../../../../commit/daba78c).

[`app/secure/app.py:247-248`](../../app/secure/app.py#L247-L248)

```python
sql = "SELECT id, title, body FROM notes WHERE owner_id = ? AND title LIKE ?"
results = db.get_db().execute(sql, (g.user["id"], f"%{q}%")).fetchall()
```

`%` and `_` in `q` still work as LIKE wildcards, but only over the user's own notes.

## Verification

[`tests/security/test_swa_inpv_01_sql_injection.py`](../../tests/security/test_swa_inpv_01_sql_injection.py)
sends both payloads as `bob`. It fails on app/vulnerable (hashes and alice's note are
returned) and passes on app/secure.

## Tools

Bandit, Semgrep (registry rules, which miss it here), ZAP active scan, pytest.

## References

- OWASP WSTG v4.2, [Testing for SQL Injection](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection)
- [OWASP Top 10:2025 A05 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
