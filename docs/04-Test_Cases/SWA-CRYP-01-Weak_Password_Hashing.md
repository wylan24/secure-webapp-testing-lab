# SWA-CRYP-01 Unsalted MD5 Password Hashes

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-CRYP-01 | [WSTG-CRYP-04](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/04-Testing_for_Weak_Encryption) | A04 Cryptographic Failures | V11.4.2 | CWE-916, CWE-759 |

## Summary

Passwords are stored as plain MD5 hex digests. MD5 is fast (billions of guesses per
second on a GPU) and there is no salt, so equal passwords give equal hashes and
precomputed tables work. Combined with SWA-INPV-01, an attacker gets every hash and
can crack weak passwords quickly.

The OWASP Top 10:2025 lists CWE-916 and CWE-759 under A04, not A07, so this is a
separate test case from the login throttling flaw (SWA-ATHN-01).

## Test Objectives

- Find how passwords are stored.
- Check for a slow, salted password hashing function (Argon2id, scrypt, bcrypt,
  PBKDF2 with enough iterations).

## Vulnerable code (before)

[`app/vulnerable/passwords.py:8`](../../app/vulnerable/passwords.py#L8) and [`:12`](../../app/vulnerable/passwords.py#L12)

```python
return hashlib.md5(password.encode()).hexdigest()
...
return stored_hash == hashlib.md5(password.encode()).hexdigest()
```

The comparison with `==` is also not constant-time.

## How to Test

**Static.** Search for `hashlib.md5`, `sha1`, `sha256` used on passwords. Bandit B324
(`hashlib` with insecure hash) and Semgrep registry rules for MD5 flag the call
(see Evidence).

**Dynamic.** Not visible from outside, except through another flaw: the UNION
payload of SWA-INPV-01 returns `password_hash` values that are 32 hex characters, the
same for two users with the same password.

**Manual.** Code review checklist items B1 and B2.

## Evidence


Final evidence run of 2026-12-09, commit `89ff5a3` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| Semgrep | insecure-hash-algorithm-md5 (medium), `app/vulnerable/passwords.py:8`<br>md5-used-as-password (medium), `app/vulnerable/passwords.py:8`<br>insecure-hash-algorithm-md5 (medium), `app/vulnerable/passwords.py:12`<br>md5-used-as-password (medium), `app/vulnerable/passwords.py:12` | nothing reported | [before](../../evidence/before/semgrep/semgrep.sarif), [after](../../evidence/after/semgrep/semgrep.sarif) |
| Bandit | B324:hashlib (high), `app/vulnerable/passwords.py:8`<br>B324:hashlib (high), `app/vulnerable/passwords.py:12` | nothing reported | [before](../../evidence/before/bandit/bandit.txt), [after](../../evidence/after/bandit/bandit.txt) |
| pytest | 3 failed, 1 passed | 0 failed, 4 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

Semgrep reported each MD5 call twice: a generic weak-hash rule and
`md5-used-as-password`, which recognises the password context. Bandit B324 flags any
MD5 use. No dynamic tool can see how passwords are stored.

## Remediation

Werkzeug's `generate_password_hash` (scrypt with a random 16-byte salt by default in
Werkzeug 3.x) and `check_password_hash` (constant-time compare). Fix commit
[`43fe120`](../../../../commit/43fe120).

[`app/secure/passwords.py:10`](../../app/secure/passwords.py#L10), [`:15`](../../app/secure/passwords.py#L15)

```python
return generate_password_hash(password)
...
return check_password_hash(stored_hash, password)
```

Existing MD5 hashes in a real system would be upgraded at the user's next successful
login; in this lab the database is re-seeded.

## Verification

[`tests/security/test_swa_cryp_01_password_hashing.py`](../../tests/security/test_swa_cryp_01_password_hashing.py)
imports `passwords.py` of the app under test (white-box). It checks that the hash is
not MD5, that two hashes of the same password differ (salt), that hashing takes more
than 10 ms, and that verification still works. The first three fail on app/vulnerable;
all four pass on app/secure.

## Tools

Bandit, Semgrep, pytest (white-box), manual review. DAST: not detectable.

## References

- OWASP WSTG v4.2, [Testing for Weak Encryption](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/04-Testing_for_Weak_Encryption)
- [OWASP Top 10:2025 A04 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [CWE-916](https://cwe.mitre.org/data/definitions/916.html), [CWE-759](https://cwe.mitre.org/data/definitions/759.html)
