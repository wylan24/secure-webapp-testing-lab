# 4. Test Cases

Each test case covers one deliberate flaw in `app/vulnerable/` and its fix in
`app/secure/`. Pages follow the WSTG test structure (Summary, Test Objectives, How to
Test, Remediation, Tools, References) plus Before / Evidence / After / Verification
sections.

"Tools that detect it" and "Status after fix" come from the final evidence run, not from
expectations ([`evidence/SUMMARY.md`](../../evidence/SUMMARY.md)). Semgrep includes the three
custom rules; see each page for which rule fired.

| ID | Title | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE | Tools that detect it (before) | Status after fix |
|---|---|---|---|---|---|---|---|
| [SWA-INPV-01](SWA-INPV-01-SQL_Injection.md) | SQL injection in note search | WSTG-INPV-05 | A05 Injection | V1.2.4 | CWE-89 | Bandit, ZAP full, pytest | Fixed: no tool reports it; tests 0 failed, 2 passed |
| [SWA-INPV-02](SWA-INPV-02-Stored_XSS.md) | Stored XSS in public comments | WSTG-INPV-02 | A05 Injection | V1.2.1, V3.4.3 | CWE-79 | Semgrep, ZAP full, pytest | Fixed: no tool reports it; tests 0 failed, 1 passed |
| [SWA-ATHZ-01](SWA-ATHZ-01-IDOR.md) | IDOR: edit another user's note | WSTG-ATHZ-04 | A01 Broken Access Control | V8.2.2 | CWE-639 | Semgrep, pytest | Fixed: no tool reports it; tests 0 failed, 2 passed |
| [SWA-SESS-01](SWA-SESS-01-CSRF.md) | No CSRF protection | WSTG-SESS-05 | A01 Broken Access Control | V3.5.1, V3.3.2 | CWE-352 | ZAP baseline, ZAP full, pytest | Fixed: no tool reports it; tests 0 failed, 2 passed |
| [SWA-CRYP-01](SWA-CRYP-01-Weak_Password_Hashing.md) | Unsalted MD5 password hashes | WSTG-CRYP-04 | A04 Cryptographic Failures | V11.4.2 | CWE-916, CWE-759 | Bandit, Semgrep, pytest | Fixed: no tool reports it; tests 0 failed, 4 passed |
| [SWA-ATHN-01](SWA-ATHN-01-No_Login_Throttling.md) | No login throttling | WSTG-ATHN-03 | A07 Authentication Failures | V6.3.1 | CWE-307 | pytest | Fixed: no tool reports it; tests 0 failed, 2 passed |
| [SWA-CONF-01](SWA-CONF-01-Hardcoded_Secret_and_Debug.md) | Hard-coded secret key, debug mode on | WSTG-CONF-02, WSTG-ERRH-01 | A02 Security Misconfiguration | V13.3.1, V13.4.2, V16.5.1 | CWE-798, CWE-489 | Bandit, Semgrep, ZAP full, pytest | Fixed: no tool reports it; tests 0 failed, 2 passed |
| [SWA-CONF-02](SWA-CONF-02-Headers_and_Cookies.md) | Missing security headers and cookie flags | WSTG-CONF-07, WSTG-SESS-02 | A02 Security Misconfiguration | V3.4.1, V3.4.3, V3.4.4, V3.3.1, V3.3.2, V3.3.4 | CWE-693, CWE-614, CWE-1004, CWE-1275 | ZAP baseline, ZAP full, pytest | Fixed: no tool reports it; tests 0 failed, 5 passed |
| [SWA-INPV-03](SWA-INPV-03-SSRF.md) | SSRF in "import CSV from URL" | WSTG-INPV-19 | A01 Broken Access Control | V1.3.6, V15.3.2 | CWE-918 | Semgrep, pytest | Fixed: no tool reports it; tests 0 failed, 4 passed |
| [SWA-SUPP-01](SWA-SUPP-01-Vulnerable_Dependency.md) | Outdated dependency with a published advisory | none in WSTG | A03 Software Supply Chain Failures | V15.2.1 | CWE-1104, CWE-1395 | OSV-Scanner, pip-audit, pytest | Fixed: no tool reports it; tests 0 failed, 1 passed |
| SWA-AI-01 _(optional, not implemented)_ | AI summary rendered as raw HTML | WSTG-CLNT-03 | LLM05:2025 Improper Output Handling | V1.2.1 | CWE-79 | | |

## Notes on the mappings

- **Password hashing is A04, not A07.** The Top 10:2025 lists CWE-916, CWE-328 and
  CWE-759 under A04 Cryptographic Failures, and A07 refers weak password stores back to
  A04. Login throttling (CWE-307) is A07. For that reason flaw 5 of the original brief
  is split into SWA-CRYP-01 and SWA-ATHN-01.
- **SSRF and CSRF are A01** in the 2025 edition (CWE-918 and CWE-352 are mapped there).
- **WSTG has no supply-chain test.** SWA-SUPP-01 uses the Top 10:2025 and ASVS only.
- **WSTG development branch.** WSTG master (unreleased v5) renames some IDs, e.g.
  SQL injection `WSTG-INJT-02`, SSRF `WSTG-INJT-16`, XSS `WSTG-CLNT-01`, weak lock-out
  `WSTG-ATHN-02`. This guide uses the released v4.2 IDs.

## Verified sources

| Reference | URL |
|---|---|
| WSTG v4.2 chapter 4 | https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/ |
| OWASP Top 10:2025 | https://top10.owasp.org/2025/ |
| OWASP ASVS 5.0 | https://github.com/OWASP/ASVS/tree/master/5.0/en |
| OWASP Top 10 for LLM 2025, LLM05 | https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/ |
