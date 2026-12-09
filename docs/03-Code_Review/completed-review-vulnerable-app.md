# Completed Manual Code Review: `app/vulnerable`

| | |
|---|---|
| Scope | `app/vulnerable/` (Python, Jinja templates, Dockerfile, requirements) at commit `ecc94bd` |
| Method | Manual review against [`review-checklist.md`](review-checklist.md); every request input traced to its sink; tool findings then compared with this review |
| Reviewer | Repository author (manual). An AI-assisted review of the fix diff is kept separately in [`evidence/code-review/`](../../evidence/code-review/) and clearly labelled. |
| Rating | OWASP Risk Rating (likelihood x impact) |

Line numbers refer to commit `ecc94bd`. Fix commits are on `main`.

## Findings

| # | Test case | File:line | Checklist | Finding | Risk | Fix commit |
|---|---|---|---|---|---|---|
| 1 | SWA-INPV-01 | [`app.py:170-177`](../../app/vulnerable/app.py#L170-L177) | A1 | `q` from the query string is placed in an f-string SQL statement. A `UNION SELECT` returns every username and password hash; `' OR 1=1 --` returns every user's notes. | **Critical**: any user can dump the users table. | [`bfdab84`](../../../../commit/bfdab84) |
| 2 | SWA-INPV-02 | [`templates/comments.html:13-14`](../../app/vulnerable/templates/comments.html#L13-L14) | A3 | `{{ c['body']\|safe }}` disables autoescaping for comment text written by any logged-in user and shown to every visitor (including logged-out ones). | **High**: stored XSS on a public page; the session cookie is also readable by JavaScript (finding 8), so it can be stolen. | [`048a6cd`](../../../../commit/048a6cd) |
| 3 | SWA-ATHZ-01 | [`app.py:134-141`](../../app/vulnerable/app.py#L134-L141), [`app.py:150-160`](../../app/vulnerable/app.py#L150-L160) | C1, C2 | `get_note()` loads a note by id only. `/notes/<id>` and `/notes/<id>/edit` therefore let any logged-in user read and overwrite any note; ids are sequential. The `UPDATE` is also not scoped to the owner. | **High**: full read/write of other users' private data. Not found by any scanner (see SUMMARY). | [`6ded443`](../../../../commit/6ded443), [`f5948de`](../../../../commit/f5948de) |
| 4 | SWA-SESS-01 | all `<form method="post">` in `templates/`; no CSRF middleware in `app.py` | D1 | No anti-CSRF token on any POST (comments, notes, import, logout, login). Combined with `SameSite` unset, another site can submit these forms with the victim's cookie. | **Medium**: modern browsers' default `SameSite=Lax` blocks most cross-site POSTs, but this is a browser default, not an app control. | [`5ca10fd`](../../../../commit/5ca10fd) |
| 5 | SWA-CRYP-01 | [`passwords.py:5-12`](../../app/vulnerable/passwords.py#L5-L12) | B1 | Passwords hashed with a single unsalted MD5. Identical passwords give identical hashes; MD5 can be brute-forced at billions of guesses per second. The comparison is not constant-time. | **High** once combined with finding 1 (hashes can be extracted). | [`43fe120`](../../../../commit/43fe120) |
| 6 | SWA-ATHN-01 | [`app.py:98-112`](../../app/vulnerable/app.py#L98-L112) | B2, B3 | No limit on failed logins; unknown usernames return faster than wrong passwords (no hash computed). | **Medium**: online password guessing and slow username enumeration. | [`5fc944d`](../../../../commit/5fc944d) |
| 7 | SWA-CONF-01 | [`app.py:18-20`](../../app/vulnerable/app.py#L18-L20), [`app.py:225-227`](../../app/vulnerable/app.py#L225-L227), [`Dockerfile:8-9`](../../app/vulnerable/Dockerfile#L8-L9) | E1, E2, E4 | Flask secret key hard-coded (anyone with the source can sign a session cookie for `user_id=3`, the admin). Container runs `flask run --debug` as root: errors show the Werkzeug debugger with source code and traceback. | **Critical**: session forgery = account takeover of any user. | [`7649d1e`](../../../../commit/7649d1e) |
| 8 | SWA-CONF-02 | [`app.py:22-29`](../../app/vulnerable/app.py#L22-L29), [`app.py:36-40`](../../app/vulnerable/app.py#L36-L40) | D2, E3 | Session cookie `HttpOnly=False`, `Secure=False`, no `SameSite`; plain HTTP; no CSP, HSTS, nosniff, framing or referrer policy. | **Medium**: makes XSS and session theft easier; no defence in depth. | [`d9a54f9`](../../../../commit/d9a54f9) |
| 9 | SWA-INPV-03 | [`importer.py:14-19`](../../app/vulnerable/importer.py#L14-L19), [`importer.py:22-27`](../../app/vulnerable/importer.py#L22-L27) | A5, A6 | The server fetches any URL with `requests.get(url)`: any host (127.0.0.1, `internal`, 169.254.169.254), redirects followed, and the first 500 characters of the response are echoed in the error message. | **High**: read access to internal-only services (full-read SSRF). | [`804cb80`](../../../../commit/804cb80) |
| 10 | SWA-SUPP-01 | [`requirements.txt:4-6`](../../app/vulnerable/requirements.txt#L4-L6) | F2 | `requests==2.31.0` has published advisories (fixed in 2.32.0, 2.32.4, 2.33.0). | **Medium**: the vulnerable code paths depend on how requests is used; upgrading is cheap. | [`8e6e337`](../../../../commit/8e6e337), [`59ccdae`](../../../../commit/59ccdae) (transitive pins with hashes, after OSV-Scanner found certifi and idna advisories) |

## Checklist items that passed

- B4: login shows the same message for unknown user and wrong password.
- B5: registration enforces an 8-character minimum (ASVS V6.2.1).
- C4: every notes, search and import route uses `login_required`.
- D3: `session.clear()` is called before setting `user_id` at login.
- F1: all dependencies are pinned to exact versions.

## Comparison with the tools

See [`evidence/SUMMARY.md`](../../evidence/SUMMARY.md) for the run this comparison is based on.
Findings 3 (IDOR) and 6 (throttling) need knowledge of who owns what, or many
requests in a row; this is where manual review and targeted regression tests are
needed. The custom Semgrep rule `swa-note-query-without-owner-check` was written
*after* this review found finding 3, to catch the same pattern automatically in
future changes.
