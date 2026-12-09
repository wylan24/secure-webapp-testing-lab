# Bandit

**What it does:** SAST for Python only. Walks the syntax tree and reports known
dangerous calls and patterns (test IDs such as `B608`).

**Install:** `pip install "bandit[sarif]"` (the `sarif` extra adds SARIF output).

**Command used here:**

```bash
bandit -r app/vulnerable -f sarif -o evidence/before/bandit/bandit.sarif --exit-zero -q
bandit -r app/vulnerable -f json  -o evidence/before/bandit/bandit.json  --exit-zero -q
```

`--exit-zero` keeps the evidence run going; the CI gate is applied later by
`scripts/summarise.py --gate`.

**Relevant tests:** `B608` SQL built from strings (SWA-INPV-01), `B324` MD5
(SWA-CRYP-01), `B201` Flask `debug=True` and `B105` hard-coded password string
(SWA-CONF-01).

**Reading the output:** `results[]`: `test_id`, `issue_severity`,
`issue_confidence`, `filename`, `line_number`. Confidence matters: `B608` is
reported with *low* confidence because Bandit cannot tell whether the string is
user-controlled.

**Limits:** Python files only (not templates, not Dockerfiles); no data flow
across functions; nothing about authorisation, CSRF or headers.
