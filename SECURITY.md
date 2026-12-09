# Security Policy

## This repository contains intentionally vulnerable code

`app/vulnerable/` is deliberately insecure. It contains SQL injection, stored XSS,
IDOR, missing CSRF protection, weak password hashing, a hard-coded secret, debug mode,
missing security headers, SSRF and an outdated dependency. It exists only to show
what can go wrong and how tools find it.

**Never deploy `app/vulnerable/` (or anything built from it) to a server, a cloud
account, or any network other than your own machine.**

Safety measures in this repository:

- Both apps are published on `127.0.0.1` only (`docker-compose.yml`). They are not
  reachable from other machines.
- Every dynamic scan (OWASP ZAP, the pytest security tests) targets only these local
  containers. Do not point the scanners at hosts you do not own or have written
  permission to test.
- ZAP runs on a Docker network marked `internal: true` that contains only the two apps
  and has no route to the internet.
- Outbound HTTP from both apps goes to a proxy that does not exist (only lab hosts are
  in `NO_PROXY`), so the SSRF-vulnerable import feature cannot be used to reach the
  internet, even by scanner payloads.
- All secrets, passwords and tokens are fake test values. Fake secrets start with
  `FAKE-DEMO-` so they are easy to recognise.
- The vulnerable app shows the banner "Intentionally vulnerable. For local training only."

`app/secure/` is the remediated version. It is a teaching example, not a hardened
production template. Review it before reusing any of it.

## Reporting a problem

If you find a vulnerability in the **secure** app, the tooling, the CI workflow, or a
real secret committed by mistake, open a GitHub issue (or a private security advisory
for anything sensitive). Flaws in the vulnerable app are intended and documented in
`docs/04-Test_Cases/`.
