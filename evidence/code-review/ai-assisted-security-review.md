# AI-assisted security review of the fixes (before -> after)

> **AI-assisted.** This review was produced by Claude Code's `/security-review`
> command (Claude Opus 5.5) on 2026-12-10. It is not a substitute for the manual
> review in [`docs/03-Code_Review/completed-review-vulnerable-app.md`](../../docs/03-Code_Review/completed-review-vulnerable-app.md).
> Every point below was checked by hand against the code; the **Manual check**
> column records the result.

## Scope and method

- Diff reviewed: `git diff e872347 f5948de -- app/secure docker-compose.yml`.
  Commit `e872347` is an exact copy of `app/vulnerable`, so this diff contains only
  the security fixes.
- `/security-review` reviews the diff against a base branch. Because the repository
  had no remote yet, a temporary local ref `refs/remotes/origin/HEAD` was pointed at
  `e872347` for the run and deleted afterwards.
- Reporting bar used by the tool: only issues with more than 80% confidence of real
  exploitability; denial of service, rate-limit tuning and outdated libraries are
  out of scope for this command (they are covered by other tools here).

## Result

**No high-confidence vulnerabilities** were reported in `app/secure` or in the
compose file. Because no finding passed the first stage, the tool's
false-positive filtering stage had nothing to filter.

## Per-fix verdicts

| Fix | AI verdict | Manual check |
|---|---|---|
| SWA-INPV-01 parameterised search | Complete. `%`/`_` in `q` only act as LIKE wildcards over the user's own notes. | **Confirmed.** `app/secure/app.py` search uses `?` placeholders for `owner_id` and the pattern. |
| SWA-INPV-02 no `\|safe` | Complete. No other `\|safe`, `Markup` or `autoescape false` in templates; CSP `script-src 'self'` as a second layer. | **Confirmed** with `grep -rn "safe\|Markup\|autoescape" app/secure/templates` (only the explanatory comment). |
| SWA-ATHZ-01 ownership | Complete. `get_note` filters `id AND owner_id`; 404 for foreign notes; UPDATE also scoped; `/`, `/search`, `/import` scope by owner; `is_admin` grants nothing. | **Confirmed.** |
| SWA-SESS-01 CSRF | Complete. `CSRFProtect` is global; every POST form has the token; no GET changes state; `Referrer-Policy: same-origin` keeps Flask-WTF's HTTPS Referer check working. | **Confirmed.** Regression tests `test_swa_sess_01_*` pass on the secure app. |
| SWA-CRYP-01 hashing | Complete. Werkzeug scrypt, salted; constant-time check; dummy hash for unknown users. | **Confirmed.** |
| SWA-ATHN-01 throttling | Functionally complete (rate-limit tuning is out of scope for the tool). | **Confirmed** by `test_swa_athn_01_*`. |
| SWA-CONF-01 secret/debug | Complete. Key from env or random; debug off; gunicorn, non-root, 1 worker (so the random key is consistent); generic 404/500; `session.clear()` at login; `next` is never used for a redirect (no open redirect). | **Confirmed.** |
| SWA-CONF-02 headers/cookie/TLS | Complete. `__Host-session` meets the prefix rules. | **Confirmed** by `test_swa_conf_02_*`. |
| SWA-INPV-03 SSRF | Complete. See notes below. | **Confirmed** by `test_swa_inpv_03_*` (including the internal-service test in the compose lab). |
| SWA-SUPP-01 requests 2.34.2 | Complete. | **Confirmed** by pip-audit / OSV-Scanner after-evidence. |
| docker-compose.yml | Port bound to 127.0.0.1; allowlist is only `http://datasource:8080`; `internal` not allowlisted. | **Confirmed.** |

## SSRF points the tool considered and dismissed

| Point | AI reasoning | Manual check |
|---|---|---|
| DNS rebinding (validate, then requests resolves again) | Needs control of DNS for an allowlisted name; the allowlist is an operator setting and here a Docker service name. | **Agree** for this lab. Documented as a residual risk in SWA-INPV-03: for internet-facing sources, pin the resolved IP or use an egress proxy. |
| RFC 1918 private ranges not blocked | By design: the approved source is on a private Docker network; the host:port allowlist is the primary control. | **Agree.** |
| Parser differentials (`user@host`, `\@`, tabs/CR/LF, trailing dot) | Userinfo rejected; whitespace can only make the host invalid. | **Agree**; `validate_url` rejects any URL with a username or password. |
| Proxy environment variables | requests honours `HTTP(S)_PROXY`; environment is trusted. | **Agree.** |

## Below the reporting bar (noted, not vulnerabilities in this lab)

| Point | Manual check / action |
|---|---|
| TLS private key generated into the image at build time | True. Acceptable for a local lab; production terminates TLS with a CA certificate. Already stated in `app/secure/Dockerfile`. |
| Fixed seed accounts with passwords in `seed.py` | True, fake test data, unchanged from the baseline. Noted in SECURITY.md that the app is not a production template. |
| `/register` says "That username is taken." (username enumeration at registration) | **True, low.** Not introduced by the fixes and not covered by any test. Accepted for this lab and listed under "Known limitations" in the README. |
| Rate-limit key uses the socket address with no proxy handling | True. Behind a reverse proxy, configure `ProxyFix` so the limiter sees the client IP. |
| HSTS `includeSubDomains` on localhost | Harmless in the lab. |

## Addendum (2026-12-10, manual): what this review missed

In the first GitHub Actions run, CodeQL reported `py/full-ssrf` (critical) in
`app/secure/importer.py`: the user's URL string was passed to `requests.get()` after the
allowlist check. The AI-assisted review above considered parser differences between
`urlsplit()` and urllib3 and judged them not exploitable. That judgement may well be
right for the cases it tried, but the design relied on two parsers agreeing. The
importer now fetches a URL rebuilt from the approved origin, so the question no longer
depends on parser behaviour. See [`scanners/codeql/triage.md`](../../scanners/codeql/triage.md)
and SWA-INPV-03.
