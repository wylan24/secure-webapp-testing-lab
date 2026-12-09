#!/usr/bin/env python3
"""Build evidence/SUMMARY.md from the raw tool output in evidence/before and evidence/after.

Only numbers that the tools actually produced are reported. A tool whose output
file is missing is shown as "not run".

    python scripts/summarise.py            # write evidence/SUMMARY.md
    python scripts/summarise.py --gate     # also exit 1 if the secure app ("after")
                                           # has any high/medium finding or a failing
                                           # security test (used by CI)
"""
import argparse
import os
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", ROOT / "evidence"))
PHASES = ("before", "after")

FLAWS = {
    "SWA-INPV-01": "SQL injection in note search",
    "SWA-INPV-02": "Stored XSS in public comments",
    "SWA-ATHZ-01": "IDOR on `/notes/<id>`",
    "SWA-SESS-01": "No CSRF protection",
    "SWA-CRYP-01": "Unsalted MD5 password hashes",
    "SWA-ATHN-01": "No login throttling",
    "SWA-CONF-01": "Hard-coded secret, debug mode",
    "SWA-CONF-02": "Missing headers / cookie flags",
    "SWA-INPV-03": "SSRF in CSV import",
    "SWA-SUPP-01": "Vulnerable dependency",
}
FLAW_DOCS = {
    "SWA-INPV-01": "SWA-INPV-01-SQL_Injection.md",
    "SWA-INPV-02": "SWA-INPV-02-Stored_XSS.md",
    "SWA-ATHZ-01": "SWA-ATHZ-01-IDOR.md",
    "SWA-SESS-01": "SWA-SESS-01-CSRF.md",
    "SWA-CRYP-01": "SWA-CRYP-01-Weak_Password_Hashing.md",
    "SWA-ATHN-01": "SWA-ATHN-01-No_Login_Throttling.md",
    "SWA-CONF-01": "SWA-CONF-01-Hardcoded_Secret_and_Debug.md",
    "SWA-CONF-02": "SWA-CONF-02-Headers_and_Cookies.md",
    "SWA-INPV-03": "SWA-INPV-03-SSRF.md",
    "SWA-SUPP-01": "SWA-SUPP-01-Vulnerable_Dependency.md",
}
SEVERITIES = ("high", "medium", "low", "info")
TOOLS = ("Semgrep", "Bandit", "pip-audit", "OSV-Scanner", "gitleaks", "ZAP baseline", "ZAP full", "pytest")


class Finding:
    def __init__(self, tool, rule, severity, location, flaw=None, title=""):
        self.tool, self.rule, self.severity, self.location = tool, rule, severity, location
        self.flaw, self.title = flaw, title or rule


def norm_sev(value):
    v = str(value).lower()
    if v in ("error", "high", "critical", "3"):
        return "high"
    if v in ("warning", "medium", "moderate", "2"):
        return "medium"
    if v in ("low", "note", "1"):
        return "low"
    return "info"


def keyword_flaw(text, table):
    text = text.lower()
    for keywords, flaw in table:
        if any(k in text for k in keywords):
            return flaw
    return None


# Keyword -> test case mapping, checked in order. Based on the rule IDs and alert
# names the tools actually emit; anything unmatched is listed as "other".
SEMGREP_MAP = [
    (("sql",), "SWA-INPV-01"),
    (("md5", "insecure-hash", "weak-hash"), "SWA-CRYP-01"),
    (("debug", "secret", "hardcoded", "missing-user"), "SWA-CONF-01"),
    (("xss", "unescaped", "safe-filter", "jinja"), "SWA-INPV-02"),
    (("csrf",), "SWA-SESS-01"),
    (("ssrf", "outbound-request"), "SWA-INPV-03"),
    (("cookie", "header"), "SWA-CONF-02"),
    (("owner-check", "idor"), "SWA-ATHZ-01"),
]
BANDIT_MAP = {
    "B608": "SWA-INPV-01", "B324": "SWA-CRYP-01", "B303": "SWA-CRYP-01",
    "B201": "SWA-CONF-01", "B105": "SWA-CONF-01", "B106": "SWA-CONF-01",
    "B310": "SWA-INPV-03", "B113": "SWA-INPV-03", "B703": "SWA-INPV-02", "B704": "SWA-INPV-02",
}
ZAP_MAP = [
    (("sql injection",), "SWA-INPV-01"),
    (("cross site scripting",), "SWA-INPV-02"),
    (("anti-csrf", "csrf"), "SWA-SESS-01"),
    (("server side request forgery",), "SWA-INPV-03"),
    (("debug error", "application error disclosure", "werkzeug", "stack trace"), "SWA-CONF-01"),
    (("content security policy", "strict-transport-security", "strict transport security",
      "x-content-type-options", "anti-clickjacking", "httponly", "secure flag", "samesite",
      "permissions policy", "site isolation", "spectre"), "SWA-CONF-02"),
]


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def parse_semgrep(d):
    data = load_json(d / "semgrep" / "semgrep.json")
    if data is None:
        return None
    out = []
    for r in data.get("results", []):
        rid = r["check_id"]
        meta = r.get("extra", {}).get("metadata", {})
        flaw = meta.get("swa-test-case") or keyword_flaw(rid, SEMGREP_MAP)
        loc = f'{r["path"].replace("/src/", "")}:{r["start"]["line"]}'
        out.append(Finding("Semgrep", rid.split(".")[-1], norm_sev(r["extra"].get("severity")), loc, flaw))
    return out


def parse_bandit(d):
    data = load_json(d / "bandit" / "bandit.json")
    if data is None:
        return None
    return [
        Finding("Bandit", f'{r["test_id"]}:{r["test_name"]}', norm_sev(r["issue_severity"]),
                f'{r["filename"]}:{r["line_number"]}', BANDIT_MAP.get(r["test_id"]))
        for r in data.get("results", [])
    ]


def parse_pip_audit(d):
    data = load_json(d / "pip-audit" / "pip-audit.json")
    if data is None:
        return None
    out, seen = [], set()
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            if (dep["name"], v["id"]) in seen:  # pip-audit can list an advisory twice
                continue
            seen.add((dep["name"], v["id"]))
            ids = [v["id"]] + v.get("aliases", [])
            out.append(Finding("pip-audit", " / ".join(ids), "high", f'{dep["name"]}=={dep["version"]}', "SWA-SUPP-01"))
    return out


def parse_osv(d):
    data = load_json(d / "osv-scanner" / "osv-scanner.json")
    if data is None:
        return None
    out = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                sev = "medium"
                for grp in pkg.get("groups", []):
                    if v["id"] in grp.get("ids", []) and grp.get("max_severity"):
                        try:
                            score = float(grp["max_severity"])
                            sev = "high" if score >= 7 else "medium" if score >= 4 else "low"
                        except ValueError:
                            pass
                out.append(Finding("OSV-Scanner", v["id"], sev, f'{p.get("name")}=={p.get("version")}', "SWA-SUPP-01"))
    return out


def parse_gitleaks(d):
    data = load_json(d / "gitleaks" / "gitleaks.json")
    if data is None:
        return None
    return [
        Finding("gitleaks", r.get("RuleID", "secret"), "high",
                f'{r.get("File", "").replace("/src/", "")}:{r.get("StartLine")}', "SWA-CONF-01")
        for r in data
    ]


TRIAGED = []  # ZAP alerts marked false positive, listed separately in SUMMARY.md


def parse_zap(path, tool):
    data = load_json(path)
    if data is None:
        return None
    out = []
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            name = a.get("name") or a.get("alert", "")
            if str(a.get("riskcode")) == "-1" or str(a.get("confidence")) == "0":
                # Marked "False Positive" by an alertFilter (see scanners/zap/triage.md).
                TRIAGED.append((tool, f'{a.get("pluginid")}: {name}', site.get("@name", "")))
                continue
            flaw = keyword_flaw(name, ZAP_MAP)
            count = int(a.get("count") or len(a.get("instances", [])) or 1)
            out.append(Finding(tool, f'{a.get("pluginid")}: {name} (x{count})', norm_sev(a.get("riskcode")), site.get("@name", ""), flaw, name))
    return out


def parse_pytest(d):
    path = d / "pytest" / "junit.xml"
    if not path.exists():
        return None, None
    root = ET.parse(path).getroot()
    results = defaultdict(lambda: Counter())
    out = []
    for case in root.iter("testcase"):
        m = re.search(r"test_swa_([a-z]+)_(\d+)", case.get("classname", "") + case.get("file", ""))
        flaw = f"SWA-{m.group(1).upper()}-{m.group(2)}" if m else None
        if case.find("skipped") is not None:
            results[flaw]["skipped"] += 1
        elif case.find("failure") is not None or case.find("error") is not None:
            results[flaw]["failed"] += 1
            out.append(Finding("pytest", case.get("name"), "high", case.get("classname"), flaw))
        else:
            results[flaw]["passed"] += 1
    return out, results


def collect(phase):
    d = EVIDENCE / phase
    found = {
        "Semgrep": parse_semgrep(d),
        "Bandit": parse_bandit(d),
        "pip-audit": parse_pip_audit(d),
        "OSV-Scanner": parse_osv(d),
        "gitleaks": parse_gitleaks(d),
        "ZAP baseline": parse_zap(d / "zap-baseline" / "zap-baseline.json", "ZAP baseline"),
        "ZAP full": parse_zap(d / "zap-full" / "zap-full.json", "ZAP full"),
    }
    found["pytest"], tests = parse_pytest(d)
    info = load_json(d / "RUN_INFO.json") or {}
    return found, tests or {}, info


def sev_counts(findings):
    c = Counter(f.severity for f in findings)
    return c


def link(phase, tool):
    paths = {
        "Semgrep": "semgrep/semgrep.sarif", "Bandit": "bandit/bandit.sarif", "pip-audit": "pip-audit/pip-audit.json",
        "OSV-Scanner": "osv-scanner/osv-scanner.sarif", "gitleaks": "gitleaks/gitleaks.sarif",
        "ZAP baseline": "zap-baseline/zap-baseline.html", "ZAP full": "zap-full/zap-full.html", "pytest": "pytest/pytest.txt",
    }
    return f"{phase}/{paths[tool]}"


def build():
    data = {p: collect(p) for p in PHASES}
    lines = ["# Evidence summary", "",
             "Generated by `scripts/summarise.py` from the raw tool output in `evidence/before/` "
             "(app/vulnerable) and `evidence/after/` (app/secure). Do not edit by hand.", ""]

    lines += ["## Runs", "", "| | before (vulnerable) | after (secure) |", "|---|---|---|"]
    for key in ("date_utc", "git_commit", "target_url"):
        lines.append(f"| {key} | {data['before'][2].get(key, 'n/a')} | {data['after'][2].get(key, 'n/a')} |")
    tool_names = sorted(set(data["before"][2].get("tools", {})) | set(data["after"][2].get("tools", {})))
    for t in tool_names:
        lines.append(f"| {t} | {data['before'][2].get('tools', {}).get(t, 'n/a')} | {data['after'][2].get('tools', {}).get(t, 'n/a')} |")
    lines.append("")

    # Table 1: findings per tool
    lines += ["## Findings per tool", "",
              "Counts of findings (for ZAP: distinct alert types; for pytest: failing tests). "
              "Severity is the tool's own rating, mapped to high / medium / low / info.", "",
              "| Tool | Before: total | high | medium | low | info | After: total | high | medium | low | info | Raw output |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for tool in TOOLS:
        row = [tool]
        for phase in PHASES:
            fs = data[phase][0][tool]
            if fs is None:
                row += ["not run"] + [""] * 4
            else:
                c = sev_counts(fs)
                row += [str(len(fs))] + [str(c.get(s, 0)) for s in SEVERITIES]
        row.append(f"[before]({link('before', tool)}) / [after]({link('after', tool)})")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")

    # Table 2: per flaw
    lines += ["## Per flaw: detected before, gone after", "",
              "A tool is listed under *Before* if at least one of its findings maps to the flaw. "
              "*After* lists any tool that still reports it on the secure app (should be none). "
              "Tests: security regression tests for that flaw (failed = flaw present).", "",
              "| ID | Flaw | Detected before by | Still detected after by | Tests before | Tests after |",
              "|---|---|---|---|---|---|"]
    gaps = []
    for flaw, title in FLAWS.items():
        cells = []
        scanners_found = []
        for phase in PHASES:
            tools = sorted({f.tool for fs in data[phase][0].values() if fs for f in fs if f.flaw == flaw})
            if phase == "before":
                scanners_found = [t for t in tools if t != "pytest"]
            cells.append(", ".join(tools) if tools else "none")
        tests = []
        for phase in PHASES:
            r = data[phase][1].get(flaw, Counter())
            tests.append(f'{r.get("failed", 0)} failed / {r.get("passed", 0)} passed' + (f' / {r["skipped"]} skipped' if r.get("skipped") else "") if r else "n/a")
        if not scanners_found:
            gaps.append(flaw)
        lines.append(f"| [{flaw}](../docs/04-Test_Cases/{FLAW_DOCS[flaw]}) | {title} | {cells[0]} | {cells[1]} | {tests[0]} | {tests[1]} |")
    lines.append("")

    lines += ["## Gaps: flaws no automated scanner found", ""]
    if gaps:
        lines.append("These flaws were found only by the security regression tests and/or manual code review, "
                     "not by any SAST, SCA, secret or DAST tool in this run:")
        lines.append("")
        lines += [f"- **{g}** {FLAWS[g]}" for g in gaps]
    else:
        lines.append("Every flaw was found by at least one scanner.")
    lines.append("")

    lines += ["## After: remaining findings on the secure app", ""]
    remaining = [f for fs in data["after"][0].values() if fs for f in fs]
    if remaining:
        lines += ["| Tool | Severity | Rule / alert | Location | Maps to |", "|---|---|---|---|---|"]
        for f in sorted(remaining, key=lambda f: (SEVERITIES.index(f.severity), f.tool)):
            lines.append(f"| {f.tool} | {f.severity} | {f.rule} | {f.location} | {f.flaw or 'other'} |")
    else:
        lines.append("None.")
    lines.append("")

    lines += ["## Triaged false positives", "",
              "ZAP leaves alerts that an `alertFilter` job marks as false positive out of its reports, "
              "so they are not in the counts above and cannot be listed from the reports. The filters "
              "are in [`scanners/zap/automation.yaml`](../scanners/zap/automation.yaml); the manual "
              "check behind each one is in [`scanners/zap/triage.md`](../scanners/zap/triage.md)."]
    if TRIAGED:
        lines.append("Alerts still present in the reports but marked false positive:")
        lines.append("")
        lines += ["| Tool | Alert | Site |", "|---|---|---|"]
        for t, rule, site in sorted(set(TRIAGED)):
            lines.append(f"| {t} | {rule} | {site} |")
    lines.append("")

    lines += ["## Before: findings that do not map to one of the ten flaws", ""]
    other = [f for fs in data["before"][0].values() if fs for f in fs if not f.flaw]
    if other:
        lines += ["| Tool | Severity | Rule / alert | Location |", "|---|---|---|---|"]
        for f in sorted(other, key=lambda f: (SEVERITIES.index(f.severity), f.tool)):
            lines.append(f"| {f.tool} | {f.severity} | {f.rule} | {f.location} |")
    else:
        lines.append("None.")
    lines.append("")

    (EVIDENCE / "SUMMARY.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")

    after = data["after"]
    bad = [f for fs in after[0].values() if fs for f in fs if f.severity in ("high", "medium")]
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gate", action="store_true", help="exit 1 if the secure app has high/medium findings or failing tests")
    args = ap.parse_args()
    bad = build()
    print(f"Wrote {EVIDENCE / 'SUMMARY.md'}")
    if args.gate and bad:
        print("GATE FAILED: high/medium findings or failing tests on the secure app:")
        for f in bad:
            print(f"  {f.tool}: {f.severity} {f.rule} {f.location}")
        sys.exit(1)


if __name__ == "__main__":
    main()
