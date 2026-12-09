# 1. Introduction and Objectives

## 1.1 Purpose

This repository is the practical companion to the report *From Code to Deployment:
Integrating Cybersecurity into Web, Mobile and AI-Enabled Development*
(see [`docs/report/`](../report/)). The report argues that security has to be built
into every stage of development and checked with a mix of static analysis, dynamic
testing and code review. This repository shows that in practice, on one small web
application:

1. **What can go wrong.** A "Notes and Data Import" web app (`app/vulnerable/`) with
   ten deliberate flaws that are common in real web applications.
2. **Which tools find it.** Well-known, freely available tools (Semgrep, Bandit,
   pip-audit, OSV-Scanner, gitleaks, OWASP ZAP) plus manual source code review and
   security regression tests.
3. **How to fix it.** The same app with every flaw fixed (`app/secure/`), one Git
   commit per fix.
4. **Proof that the fix works.** Tool output before and after, committed in
   `evidence/`, and regression tests that fail on the vulnerable app and pass on the
   secure one.

## 1.2 Scope

In scope:

- Server-rendered web application security (Python/Flask, SQLite, Jinja templates).
- The ten test cases in [`04-Test_Cases`](../04-Test_Cases/README.md), mapped to the
  OWASP Web Security Testing Guide (WSTG) v4.2, the OWASP Top 10:2025, OWASP ASVS 5.0
  and CWE.
- Static application security testing (SAST), software composition analysis (SCA),
  secret scanning, dynamic application security testing (DAST), manual code review.

Out of scope:

- Mobile applications, infrastructure and cloud configuration, denial of service,
  social engineering.
- Production hardening beyond the application itself (TLS termination, WAF,
  monitoring). The secure app is a teaching example, not a production template.

## 1.3 Audience

- Students and junior developers who want to see real examples of common flaws and
  their fixes.
- Testers who want a ready-made, legal target to practise with WSTG test cases.
- Reviewers of the report who want evidence that its recommendations work.

## 1.4 How this guide is organised

The structure follows the OWASP WSTG, chapter 4 "Web Application Security Testing":

| Folder | Content |
|---|---|
| `01-Introduction_and_Objectives` | This page |
| `02-Methodology` | SAST, DAST, SCA, code review: what each finds and when to use it |
| `03-Code_Review` | Manual review checklist and the completed review of the vulnerable app |
| `04-Test_Cases` | One page per flaw, WSTG format plus before/after sections |
| `05-Tools` | One page per tool: install, exact command used, how to read output, limits |
| `06-Checklists` | Pre-release checklist (Markdown and CSV) |
| `07-Reporting` | Findings report template based on the WSTG Reporting chapter |

## 1.5 Ethics and safety

- The vulnerable app is intentionally insecure. Run it only on your own machine. It is
  published on `127.0.0.1` only.
- Only test systems you own or have written permission to test. Every scan in this
  repository targets the local containers and nothing else.
- All credentials and secrets in the repository are fake (`FAKE-DEMO-...`).
- See [`SECURITY.md`](../../SECURITY.md).

## 1.6 Standards and versions used

| Standard | Version | Why this version |
|---|---|---|
| OWASP WSTG | v4.2 | Latest stable release; `wstg.owasp.org/stable/` points to it. The development branch renames IDs (for example SQL injection is `WSTG-INJT-02` there), so test case pages also list the development ID where it differs. |
| OWASP Top 10 | 2025 | Current edition. |
| OWASP ASVS | 5.0 | Current edition. |
| OWASP Top 10 for LLM Applications | 2025 | Used for the optional AI test case. |
| CWE | current | |

All IDs were checked against the official pages when written. Links are in each test case.
