# Web Application Security Test Report — Template

Structure follows the OWASP WSTG v4.2 Reporting chapter
(https://wstg.owasp.org/v4.2/5-Reporting/). Copy this file and fill it in.
An example finding from this repository is filled in at the end.

---

## 1. Introduction

### 1.1 Version control

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | YYYY-MM-DD | | First draft |

### 1.2 Table of contents

### 1.3 The team

| Name | Role | Contact |
|---|---|---|

### 1.4 Scope

- Application and version / commit:
- URLs and environments tested (e.g. `https://127.0.0.1:8002`, test environment only):
- Accounts used (test accounts only):
- In scope / out of scope:

### 1.5 Limitations

What could not be tested and why (time, access, environment, tools not run).

### 1.6 Timeline

| Date | Activity |
|---|---|

### 1.7 Disclaimer

This test is a point-in-time assessment of the scope above. It does not prove the
absence of other vulnerabilities.

## 2. Executive summary

- Objective of the test, in one or two sentences.
- Overall result and the most important risks, in business language.
- Number of findings by severity:

| Critical | High | Medium | Low | Informational |
|---|---|---|---|---|
| | | | | |

- Main recommendations (top three).

## 3. Findings

### 3.1 Findings summary

| ID | Title | Severity | WSTG ID | Status |
|---|---|---|---|---|

### 3.2 Findings details

For each finding:

| Field | Content |
|---|---|
| ID | |
| Title | |
| Severity (OWASP Risk Rating: likelihood x impact) | |
| WSTG reference | |
| OWASP Top 10:2025 / CWE | |
| Affected component (URL, parameter, file:line) | |
| Description | What is wrong, in plain language |
| Steps to reproduce | Exact requests / payloads |
| Evidence | Screenshot, request/response, tool output file |
| Impact | What an attacker can do |
| Recommendation | Concrete fix, with references |
| Verification | How the fix was re-tested and the result |

## Appendices

- Tools and versions used (copy from `evidence/*/RUN_INFO.json`)
- Raw tool output (link to `evidence/`)
- Test accounts and data used

## References

- OWASP WSTG v4.2: https://wstg.owasp.org/v4.2/
- OWASP Risk Rating Methodology: https://owasp.org/www-community/OWASP_Risk_Rating_Methodology

---

## Example: finding written up from this repository

| Field | Content |
|---|---|
| ID | SWA-ATHZ-01 |
| Title | Any logged-in user can read and edit any note (IDOR) |
| Severity | High — likelihood high (sequential ids, only a login needed), impact high (read/write of all private notes) |
| WSTG reference | WSTG-ATHZ-04 Testing for Insecure Direct Object References |
| OWASP Top 10:2025 / CWE | A01:2025 Broken Access Control / CWE-639 |
| Affected component | `GET /notes/<id>`, `POST /notes/<id>/edit`; `app/vulnerable/app.py` `get_note()` |
| Description | Notes are loaded by id without checking the owner. |
| Steps to reproduce | 1. Log in as `bob`. 2. Open `/notes/2` (Alice's note). 3. Submit the edit form for `/notes/2/edit`. |
| Evidence | `evidence/before/pytest/pytest.txt` (`test_other_user_cannot_read_note`, `test_other_user_cannot_edit_note` fail) |
| Impact | Disclosure and tampering of every user's private notes. |
| Recommendation | Query by id **and** owner (`WHERE id = ? AND owner_id = ?`), return 404 for notes the user does not own. OWASP Authorization Cheat Sheet. |
| Verification | Fixed in commit `6ded443`; both tests pass in `evidence/after/pytest/`. |
