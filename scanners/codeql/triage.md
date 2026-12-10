# CodeQL triage (secure app)

The CI gate (`.github/workflows/security.yml`, job `codeql`) fails on any CodeQL result in
`app/secure/`, except the rule + file pairs listed here. Each entry says what CodeQL
reported, what was changed because of it, and why what remains is accepted.

## py/full-ssrf → fixed

**Reported** in the first CI run (2026-12-09): `py/full-ssrf`, critical,
`app/secure/importer.py`: "The full URL of this request depends on a user-provided value."

`validate_url()` checked the URL against the allowlist and raised an error if it failed,
but the user's own string was then passed to `requests.get()`. CodeQL does not treat a
function that raises as a guard, and it had a point: two URL parsers (`urlsplit` for the
check, urllib3 for the request) read the same string, and any difference between them is
a way around the check.

**Fix** (`fix(SWA-INPV-03): fetch a URL rebuilt from the approved origin`):
`validate_url()` now returns a new URL made of the approved origin from the
administrator's setting (`scheme://host:port`) plus the user's path and query,
percent-encoded. The user's string never reaches `requests`. `py/full-ssrf` no longer
reports.

## py/partial-ssrf in `app/secure/importer.py` → accepted

**Reported** after the fix: `py/partial-ssrf`: part of the URL (the path and query)
depends on user input.

**Why it is accepted.** Choosing which file to import from the approved data source is
the feature. The scheme, host and port come only from `IMPORT_ALLOWED_ORIGINS`;
the address is resolved and checked; redirects are off; the response size is capped and
never echoed. In OWASP's SSRF guidance and in this project's review scope, control of
the path alone on an approved host is not SSRF. If a data source ever exposes sensitive
paths, restrict the import to an allowlist of exact URLs instead.

**Gate rule:** `ruleId == "py/partial-ssrf"` and file `app/secure/importer.py` is
ignored. Any other rule, or this rule in any other file, fails the build.
