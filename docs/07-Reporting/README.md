# 7. Reporting

| File | What it is |
|---|---|
| [report-template.md](report-template.md) | A test report template following the [WSTG v4.2 Reporting](https://wstg.owasp.org/v4.2/5-Reporting/) structure: introduction, executive summary, findings, appendices. Includes one filled-in example finding (SWA-ATHZ-01). |
| [../../evidence/SUMMARY.md](../../evidence/SUMMARY.md) | The generated before/after summary from the last evidence run. Use its tables as the findings appendix. |

## Writing a report from this lab

1. Copy `report-template.md`.
2. Fill the scope and dates from `evidence/*/RUN_INFO.json` (date, commit, tool versions).
3. For each test case, copy the finding block and take the text from the test case page
   in [`../04-Test_Cases/`](../04-Test_Cases/): description, evidence links, remediation.
4. State what was not tested or could not run (see the "Gaps" section of `SUMMARY.md`
   and the README's "Known limitations").
