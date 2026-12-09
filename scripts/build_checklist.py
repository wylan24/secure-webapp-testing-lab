#!/usr/bin/env python3
"""Generate docs/06-Checklists/pre-release-checklist.md from checklist.csv.

The CSV is the single source (open it in a spreadsheet to fill in the Status
column); run this script after editing it.
"""
import csv
from pathlib import Path

DIR = Path(__file__).resolve().parents[1] / "docs" / "06-Checklists"
STAGES = ["Design", "Code", "Test", "Deploy", "Maintain"]


def main():
    with (DIR / "checklist.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    # A "|" inside a cell would break the Markdown table.
    rows = [{k: (v or "").replace("|", "\\|") for k, v in r.items()} for r in rows]
    out = [
        "# Pre-release Security Checklist",
        "",
        "Generated from [`checklist.csv`](checklist.csv) by `scripts/build_checklist.py`; "
        "edit the CSV, not this file.",
        "",
        "Every item is a yes/no question with the tool, test or evidence that proves the "
        "answer. A release needs **yes** (or a written, approved reason for **n.a.**) on every "
        "item. Items are grouped by lifecycle stage, matching Section 11 of the report.",
        "",
    ]
    for stage in STAGES:
        out += [f"## {stage}", "", "| | ID | Check | Proof | Test case | ASVS 5.0 |", "|---|---|---|---|---|---|"]
        for r in rows:
            if r["Stage"] == stage:
                box = "[x]" if r["Status (yes/no/n.a.)"].strip().lower() == "yes" else "[ ]"
                out.append(
                    f"| {box} | {r['ID']} | {r['Check (answer yes/no)']} | {r['How to prove it (tool / test / evidence)']} "
                    f"| {r['Test case']} | {r['ASVS 5.0']} |"
                )
        out.append("")
    out += ["Sign-off: ____________________  Date: __________", ""]
    (DIR / "pre-release-checklist.md").write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"wrote {DIR / 'pre-release-checklist.md'} ({len(rows)} items)")


if __name__ == "__main__":
    main()
