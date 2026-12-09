# gitleaks

**What it does:** finds secrets (API keys, tokens, private keys, passwords) in
files and in every commit of the Git history.

**Install:** Docker image `ghcr.io/gitleaks/gitleaks`, or binaries from GitHub releases.

**Commands used here:**

```bash
# 1. The app as it is, default rules, no allowlist (shows what gitleaks finds)
gitleaks dir /src/app/vulnerable --config /src/scanners/gitleaks/default-only.toml \
  --report-format sarif --report-path /src/evidence/before/gitleaks/gitleaks.sarif --redact=50 --exit-code 0

# 2. The whole Git history with the repository config (this is the CI gate)
gitleaks git /src --config /src/.gitleaks.toml --report-format sarif \
  --report-path /src/evidence/repo/gitleaks-history.sarif --redact=50
```

**The allowlist:** [`.gitleaks.toml`](../../.gitleaks.toml) extends the default
rules and allows exactly one value: the deliberate fake Flask key of SWA-CONF-01.
The comment in the file explains why. Any other secret still fails CI.

**Reading the output:** `RuleID`, `File`, `StartLine`, `Secret` (redacted with
`--redact`), `Commit` for history scans.

**Limits:** pattern- and entropy-based. A secret without a recognisable format
or keyword (for example a short password in a variable called `x`) can be missed;
whether the deliberate demo secret is found is recorded in the evidence.
