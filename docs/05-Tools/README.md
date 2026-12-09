# 5. Tools

All tools are free, widely used and run from official Docker images or PyPI
packages. `scripts/run-all.sh` runs every one of them with the exact commands
shown on these pages. Versions and image digests used for the committed
evidence are in `evidence/before/RUN_INFO.json` and `evidence/after/RUN_INFO.json`.

| Tool | Type | What it is good at here | Page |
|---|---|---|---|
| Semgrep | SAST | Pattern rules for code and templates; custom rules for this app | [Semgrep](Semgrep.md) |
| Bandit | SAST (Python) | Dangerous Python calls: MD5, debug=True, SQL strings, hard-coded passwords | [Bandit](Bandit.md) |
| pip-audit | SCA | Known vulnerabilities in pinned PyPI packages | [pip-audit](pip-audit.md) |
| OSV-Scanner | SCA | Same question, different database (OSV.dev); SARIF output | [OSV-Scanner](OSV-Scanner.md) |
| gitleaks | Secret scanning | Secrets in files and Git history | [gitleaks](gitleaks.md) |
| OWASP ZAP | DAST | Headers, cookies, injection and error pages seen over HTTP | [ZAP](ZAP.md) |
| pytest + requests | Security regression tests | Proving each flaw is present / fixed | [pytest](pytest.md) |
| CodeQL (CI only) | SAST | Data-flow analysis in GitHub Actions | [CodeQL](CodeQL.md) |

`trivy` was considered but not used: this repository has no OS-package or IaC
findings to show beyond what pip-audit and OSV-Scanner already cover.
