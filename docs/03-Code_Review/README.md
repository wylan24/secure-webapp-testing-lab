# 3. Code Review

Tools find patterns. A reviewer finds missing rules: an owner check that is not there,
a form without a token, a login without a limit. In the final evidence run, the static
tools with their default rules (Semgrep registry rulesets, Bandit) missed six of the ten
flaws: stored XSS, IDOR, CSRF, login throttling, headers and cookies, and SSRF. Custom
Semgrep rules, written after the manual review, recovered three of them (XSS, IDOR,
SSRF). Missing login throttling was reported by no scanner at all, and IDOR and SSRF by
no dynamic scanner. Those were found by reading the code against a checklist and
proved with regression tests.

| File | What it is |
|---|---|
| [review-checklist.md](review-checklist.md) | The checklist used: OWASP Code Review Guide topics mapped to ASVS 5.0 requirements, sections A to F. |
| [completed-review-vulnerable-app.md](completed-review-vulnerable-app.md) | The completed manual review of `app/vulnerable`: each finding with file:line, risk, the checklist item and the fix commit. |
| [AI-assisted review of the fixes](../../evidence/code-review/ai-assisted-security-review.md) | Claude Code `/security-review` on the before → after diff. Labelled AI-assisted; every point was checked by hand and marked confirmed or not. |

## How the review was done

1. Read each route in `app/vulnerable/app.py` from request to response, with the
   checklist open. Note file and line for every "no".
2. Rate each finding (likelihood × impact, as in the report template) and map it to a
   test case ID.
3. After each fix commit, review the diff of that commit only, and check the regression
   test fails before and passes after.
4. Run an AI-assisted review on the full diff as a second opinion. Treat its output as
   leads, not results: each point is confirmed against the code before it is accepted.

## What the AI-assisted review did and did not add

It reported no vulnerability in the fixed app and gave a short verdict per fix. Its
useful output was the list of residual risks below the reporting bar (DNS rebinding
window in the importer, username enumeration at registration, limiter behind a proxy),
which were then written into the test case pages. It did not find the transitive
dependency advisories (OSV-Scanner did), and it judged the importer's reliance on two URL
parsers safe, where CodeQL flagged it and the code was changed. It is a reviewer's aid, not a replacement for
the checklist or the tools.
