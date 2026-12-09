# Contributing

Thanks for helping. Ground rules:

1. **Keep the two apps parallel.** `app/vulnerable/` and `app/secure/` must stay as
   similar as possible, so `diff -r app/vulnerable app/secure` shows only security
   changes. If you add a feature, add it to both.
2. **One flaw, one test case.** A new flaw needs: the vulnerable code, the fix, a
   page in `docs/04-Test_Cases/` using the existing template, a regression test in
   `tests/security/` that fails on the vulnerable app and passes on the secure app,
   and a row in the index and checklist.
3. **Verify references.** WSTG IDs refer to WSTG v4.2 (stable). Check every WSTG ID,
   OWASP Top 10:2025 category, ASVS 5.0 requirement and CWE against the official
   source before you write it down.
4. **No real secrets.** Fake values must start with `FAKE-DEMO-`.
5. **Local targets only.** Never add a scan, test or script that targets a host other
   than the local containers.
6. **Re-run the evidence.** If you change an app or scanner config, run
   `bash scripts/run-all.sh` and commit the updated `evidence/`.
7. Commit messages follow Conventional Commits; fixes reference the test case ID,
   for example `fix(SWA-ATHZ-01): enforce note ownership check`.

By contributing you agree that code is licensed under MIT and documentation under
CC BY-SA 4.0 (see `LICENSE` and `LICENSE-docs`).
