# SWA-ATHN-01 No Login Throttling

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-ATHN-01 | [WSTG-ATHN-03](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism) | A07 Authentication Failures | V6.3.1 | CWE-307 |

## Summary

`POST /login` accepts unlimited wrong passwords for any account at full speed, so
online password guessing and credential stuffing are not slowed down.

## Test Objectives

- Send repeated wrong passwords for one account and observe whether the app slows
  down, blocks or asks for more.
- Check that the control cannot be used to lock real users out for long.

## Vulnerable code (before)

[`app/vulnerable/app.py:99-111`](../../app/vulnerable/app.py#L99-L111): the login route
has no limit, delay or counter.

## How to Test

**Static.** Not detectable by pattern rules: the problem is a missing control.

**Dynamic.** Send 10 or more wrong passwords for one user in a row and look for HTTP
429 or a lock-out message. The baseline and active ZAP scans have no brute-force rule;
ZAP's fuzzer or Burp Intruder can do it manually.

**Manual.** Code review checklist item B3.

## Evidence


Final evidence run of 2026-12-10, commit `1328761` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| pytest | 1 failed, 1 passed | 0 failed, 2 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

No scanner reported this flaw: not SAST (a missing control has no pattern), not ZAP
(no brute-force rule in the baseline or active scan). Only the regression test and
manual review found it. This is the clearest gap in the evidence: see
[`evidence/SUMMARY.md`](../../evidence/SUMMARY.md), "Gaps".

## Remediation

Flask-Limiter allows 5 failed attempts per username and 20 per client IP per minute,
then answers HTTP 429. Only failed attempts (HTTP 401) count, and the window is
short, so an attacker cannot lock a real user out for long. Unknown usernames are
checked against a dummy hash so response time does not reveal which accounts exist.
Fix commit [`38981ac`](../../../../commit/38981ac).

[`app/secure/app.py:165-181`](../../app/secure/app.py#L165-L181)

```python
@limiter.limit("5 per minute", methods=["POST"], key_func=_login_username_key, deduct_when=_failed_login)
@limiter.limit("20 per minute", methods=["POST"], deduct_when=_failed_login)
def login():
    ...
    stored = user["password_hash"] if user else DUMMY_HASH
```

Limits: the counter is in process memory (one gunicorn worker). With several workers
or hosts, use a shared store such as Redis. Behind a reverse proxy, configure
`ProxyFix` so the limiter sees the client address and not the proxy's.

## Verification

[`tests/security/test_swa_athn_01_login_throttling.py`](../../tests/security/test_swa_athn_01_login_throttling.py)
registers a throwaway account (so alice, bob and admin are never locked) and sends 10
wrong passwords. It fails on app/vulnerable (all 401) and passes on app/secure (429
from the 6th attempt). A second test checks that a correct login still works.

## Tools

pytest, manual review. SAST and ZAP: not detected.

## References

- OWASP WSTG v4.2, [Testing for Weak Lock Out Mechanism](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Top 10:2025 A07 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)
