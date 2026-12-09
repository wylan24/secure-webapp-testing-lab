# SWA-SUPP-01 Dependency with Published Advisories

| ID | WSTG v4.2 | OWASP Top 10:2025 | ASVS 5.0 | CWE |
|---|---|---|---|---|
| SWA-SUPP-01 | none (WSTG has no dependency test) | A03 Software Supply Chain Failures | V15.2.1 | CWE-1104, CWE-1395 |

## Summary

app/vulnerable pins `requests==2.31.0`, which has published advisories fixed in later
releases. Its other dependencies are not pinned at all, so each build may pull different
transitive versions.

## Test Objectives

- List direct and transitive dependencies with exact versions.
- Match them against advisory databases.
- Check that the build installs exactly the reviewed versions.

## Vulnerable code (before)

[`app/vulnerable/requirements.txt:6`](../../app/vulnerable/requirements.txt#L6)

```text
requests==2.31.0
```

## How to Test

**SCA.** `pip-audit -r requirements.txt` and `osv-scanner scan source -L requirements.txt`.
pip-audit reported PYSEC-2026-1873, PYSEC-2026-1872 and PYSEC-2026-2275 for requests
2.31.0 (fixed in 2.32.0, 2.32.4 and 2.33.0).

**What the first fix missed.** The first fix ([`8e6e337`](../../../../commit/8e6e337))
upgraded only `requests`. pip-audit runs with `--no-deps` here, so it checked only the
seven direct pins and reported nothing. OSV-Scanner resolves the transitive tree and
found advisories in `certifi 2026.7.22` (PYSEC-2026-4320) and `idna 3.9`
(PYSEC-2026-215) in the "after" run. The second fix
([`59ccdae`](../../../../commit/59ccdae)) pins the whole tree with hashes. Running two
SCA tools found what one missed.

**Manual.** Code review checklist items F1 and F2.

## Evidence


Final evidence run of 2026-12-09, commit `89ff5a3` (see `evidence/*/RUN_INFO.json` for tool versions). Only tools that reported something for this flaw are listed; the rest reported nothing.

| Tool | Before (app/vulnerable) | After (app/secure) | Raw output |
|---|---|---|---|
| pip-audit | PYSEC-2026-1873 / CVE-2024-35195 / GHSA-9wx4-h78v-vm56 (high)<br>PYSEC-2026-1872 / CVE-2024-47081 / GHSA-9hjg-9r4m-mvj7 (high)<br>PYSEC-2026-2275 / CVE-2026-25645 / GHSA-gc5v-m9x4-r6x2 (high) | nothing reported | [before](../../evidence/before/pip-audit/pip-audit.md), [after](../../evidence/after/pip-audit/pip-audit.json) |
| OSV-Scanner | PYSEC-2026-1872 (medium)<br>PYSEC-2026-1873 (medium)<br>PYSEC-2026-2275 (medium)<br>GHSA-9hjg-9r4m-mvj7 (medium)<br>GHSA-9wx4-h78v-vm56 (medium)<br>GHSA-gc5v-m9x4-r6x2 (medium)<br>PYSEC-2026-4320 (high)<br>GHSA-6q48-6c7w-9gw2 (high)<br>PYSEC-2026-215 (medium)<br>GHSA-65pc-fj4g-8rjx (medium) | nothing reported | [before](../../evidence/before/osv-scanner/osv-scanner.json), [after](../../evidence/after/osv-scanner/osv-scanner.json) |
| pytest | 1 failed, 0 passed | 0 failed, 1 passed | [before](../../evidence/before/pytest/pytest.txt), [after](../../evidence/after/pytest/pytest.txt) |

pip-audit reports no severity, so `summarise.py` counts each advisory as high.
OSV-Scanner severities come from the advisories' CVSS scores. OSV-Scanner also lists
`certifi` and `idna` for app/vulnerable because it resolves transitive dependencies;
pip-audit with `--no-deps` sees only `requests`.

## Remediation

[`app/secure/requirements.in`](../../app/secure/requirements.in) lists the direct
dependencies. [`app/secure/requirements.txt`](../../app/secure/requirements.txt) is a
lock generated from it with `pip-compile --generate-hashes` on `python:3.13-slim`
(the image's own platform), with every transitive package pinned and hashed. The
Dockerfile installs it with `pip install --require-hashes`, so a changed or substituted
package fails the build.

Keep it current: Dependabot or Renovate for pull requests, and the CI SCA step to fail
on new advisories (pre-release checklist items MNT-01 to MNT-04).

## Verification

[`tests/security/test_swa_supp_01_dependencies.py`](../../tests/security/test_swa_supp_01_dependencies.py)
checks the pinned `requests` version is at least 2.33.0. The full check is pip-audit
and OSV-Scanner reporting nothing for app/secure, which the CI gate enforces.

## Tools

pip-audit, OSV-Scanner, pytest (version check).

## References

- [OWASP Top 10:2025 A03 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/)
- [OWASP Vulnerable Dependency Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)
- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html), [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html)
