# SWA-ATHZ-01 Insecure Direct Object Reference on Notes

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-ATHZ-01 | [WSTG-ATHZ-04](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References) | A01 Broken Access Control | V8.2.2 | CWE-639 |

## Summary

Notes are private, but `/notes/<id>` and `/notes/<id>/edit` load a note by its id
alone. Any logged-in user can read and overwrite another user's note by changing the
number in the URL.

## Test Objectives

- Find request parameters that reference objects directly (here: the note id).
- As a second user, request objects that belong to the first user.
- Check both read and write paths.

## Vulnerable code (before)

[`app/vulnerable/app.py:134-140`](../../app/vulnerable/app.py#L134-L140) and
[`:151-160`](../../app/vulnerable/app.py#L151-L160)

```python
def get_note(note_id):
    note = db.get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    ...
conn.execute("UPDATE notes SET title = ?, body = ? WHERE id = ?", (...,  note["id"]))
```

The query is parameterised, so SQL injection tools see nothing wrong. The flaw is a
missing business rule (owner check), which is why most scanners miss it.

## How to Test

**Static.** Review every query on an owned resource for an owner condition. The
registry rules have no knowledge of "notes belong to users"; the custom Semgrep rule
`swa-note-query-without-owner-check` flags note queries without `owner_id`.

**Dynamic.** Log in as `alice`, note the id of her private note. Log in as `bob` in a
second browser and open `/notes/<alice's id>` and `/notes/<alice's id>/edit`, then
submit the form. ZAP has no rule that knows two users' objects, so this needs a
two-user test (manual, Burp Autorize-style, or the pytest below).

**Manual.** Code review checklist items C1–C3 (ownership checked in the query; same response for "not yours" and "missing").

## Evidence


Final evidence run of 2026-12-09, commit `89ff5a3` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| Semgrep | swa-note-query-without-owner-check (medium), `app/vulnerable/app.py:135`<br>swa-note-query-without-owner-check (medium), `app/vulnerable/app.py:155` | nothing reported | [before](../../evidence/before/semgrep/semgrep.sarif), [after](../../evidence/after/semgrep/semgrep.sarif) |
| pytest | 2 failed, 0 passed | 0 failed, 2 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

Only the custom Semgrep rule and the two-user regression tests found it. ZAP scanned
as a single user (alice) and has no way to know which notes belong to whom, so it
reported nothing. Neither did Bandit or the Semgrep registry rules: the query is
parameterised and looks correct.

## Remediation

Look the note up by id **and** owner, and return 404 (not 403) for someone else's note
so ids do not reveal which notes exist. Fix commits
[`6ded443`](../../../../commit/6ded443) and [`f5948de`](../../../../commit/f5948de)
(UPDATE also scoped to the owner).

[`app/secure/app.py:205-214`](../../app/secure/app.py#L205-L214), [`:229-233`](../../app/secure/app.py#L229-L233)

```python
note = db.get_db().execute(
    "SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, g.user["id"])
).fetchone()
...
"UPDATE notes SET title = ?, body = ? WHERE id = ? AND owner_id = ?",
```

## Verification

[`tests/security/test_swa_athz_01_idor.py`](../../tests/security/test_swa_athz_01_idor.py):
alice creates a note with a random marker; bob reads it and posts an edit. Both tests
fail on app/vulnerable and pass on app/secure (404, note unchanged).

## Tools

Semgrep (custom rule), pytest, manual review. ZAP: not detectable.

## References

- OWASP WSTG v4.2, [Testing for Insecure Direct Object References](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP Top 10:2025 A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
