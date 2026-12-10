# SWA-INPV-03 Server-Side Request Forgery in CSV Import

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-INPV-03 | [WSTG-INPV-19](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery) | A01 Broken Access Control | V1.3.6, V15.3.2 | CWE-918 |

## Summary

`POST /import` fetches a CSV file from a URL the user enters. app/vulnerable fetches any
URL: its own loopback interface, services on the internal Docker network, or a cloud
metadata address (169.254.169.254). It follows redirects, and when the content is not a
valid CSV it shows the first 500 characters in the error message. So the user can read
responses from hosts they cannot reach themselves.

In the lab, the `internal` service (no published port) returns
`FAKE-DEMO-INTERNAL-TOKEN-not-a-real-credential` to show the impact. For safety, both
app containers send outbound HTTP to a proxy that does not exist, with only the lab
hosts in `NO_PROXY` (`docker-compose.yml`). The SSRF still reaches `internal`,
`datasource` and loopback, but cannot be used to reach the internet.

## Test Objectives

- Find features where the server fetches a user-supplied URL.
- Try loopback, internal names, link-local and redirect targets.
- Check what the response reveals (content, errors, timing).

## Vulnerable code (before)

[`app/vulnerable/importer.py:18`](../../app/vulnerable/importer.py#L18), [`:26`](../../app/vulnerable/importer.py#L26)

```python
resp = requests.get(url, timeout=5)
...
raise ImportFailed("CSV must have 'name' and 'value' columns. Got: " + text[:500])
```

## How to Test

**Static.** Trace user input into `requests.get`/`urlopen`. The Semgrep registry rules
did not report this call in our runs (the URL reaches `requests.get` through a
helper module). The custom rule `swa-outbound-request-without-ssrf-controls` flags
outbound requests that are not preceded by `validate_url()` or that follow redirects.

**Dynamic.** As alice, import `http://internal:9000/` and `http://127.0.0.1:8000/healthz`.
On app/vulnerable the error message contains the fake token / `{"status": "ok"}`.
ZAP's SSRF rule (40046) needs an out-of-band callback server (OAST); it is turned off
in [`scanners/zap/automation.yaml`](../../scanners/zap/automation.yaml) so no scan
traffic leaves the machine. ZAP therefore does not test SSRF in this lab.

**Manual.** Code review checklist items A5 and A6.

## Evidence


Final evidence run of 2026-12-10, commit `1328761` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| Semgrep | swa-outbound-request-without-ssrf-controls (medium), `app/vulnerable/importer.py:18` | nothing reported | [before](../../evidence/before/semgrep/semgrep.sarif), [after](../../evidence/after/semgrep/semgrep.sarif) |
| pytest | 3 failed, 1 passed | 0 failed, 4 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

Only the custom Semgrep rule and the regression tests found it. The Semgrep registry
rules and Bandit reported nothing, and ZAP has no SSRF rule in this image. In the lab
the apps cannot reach the internet (see Summary), so ZAP payloads that put external
URLs into the import field could not have shown an SSRF to an external host anyway.

## Remediation

Fix commit [`11f732a`](../../../../commit/11f732a), with a follow-up after CodeQL
(see below). [`app/secure/importer.py:43-89`](../../app/secure/importer.py#L43-L89)

1. Allowlist of approved `scheme + host + port` combinations from
   `IMPORT_ALLOWED_ORIGINS` (compose sets `http://datasource:8080`). No `user:pass@`.
2. Resolve the host and refuse loopback, link-local, unspecified, multicast and
   reserved addresses.
3. Fetch a URL **rebuilt** from the approved origin (administrator setting) plus the
   user's path and query, percent-encoded. The user's own string never reaches
   `requests`.
4. `allow_redirects=False`, timeouts `(3, 5)`, 1 MB cap.
5. Generic error messages; fetched content is never echoed.

**Follow-up found by CodeQL.** The first version passed the user's string to
`requests.get()` after `validate_url()` had checked it. In the first GitHub Actions run
CodeQL reported `py/full-ssrf` (critical): a function that raises on bad input is not a
guard it recognises, and two URL parsers (`urlsplit` for the check, urllib3 for the
request) reading the same string is a real weakness. Step 3 was added in response.
CodeQL then reported `py/partial-ssrf` (the user chooses the path on the approved host),
which is the feature and is accepted in
[`scanners/codeql/triage.md`](../../scanners/codeql/triage.md). None of the other tools,
nor the AI-assisted review, flagged this.

Residual risk: the name is resolved twice (once in `validate_url`, once by
`requests`). Someone who controls DNS for an allowlisted name could use DNS rebinding.
The allowlist here is a Docker service name, so this is not exploitable in the lab.
For internet sources, connect to the checked IP or use an egress proxy. Private ranges
(10/8, 172.16/12, 192.168/16) are not blocked because the approved source is itself on
a private Docker network; the allowlist is the main control.

## Verification

[`tests/security/test_swa_inpv_03_ssrf.py`](../../tests/security/test_swa_inpv_03_ssrf.py):
loopback content not returned, metadata address rejected before connecting, internal
token not leaked (compose lab only), approved data source still imports. The three
security tests fail on app/vulnerable; all four pass on app/secure.

## Tools

Semgrep (custom rule), CodeQL (CI), pytest, manual review. ZAP: no SSRF rule in this image.

## References

- OWASP WSTG v4.2, [Testing for Server-Side Request Forgery](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery)
- [OWASP Top 10:2025 A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
