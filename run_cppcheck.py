#!/usr/bin/env python3
"""
run_cppcheck.py

Run cppcheck over a source tree and produce JSON findings.

Usage examples:
  python run_cppcheck.py . ./reports --subdir julia_tests --includes "/usr/include" --std c11
  python run_cppcheck.py . ./reports --subdir julia_tests --includes "/usr/include" --std c11 --filter-severity information

Notes:
 - This script uses a template for cppcheck and parses stderr into JSON.
 - Filtering of severities is performed in Python (reliable across cppcheck versions).
"""
import argparse
import subprocess
import json
from pathlib import Path
import shlex
import sys

def build_cmd(cppcheck_exe: str, target_dir: Path, includes: str, std: str, extra_args: str):
    # template fields: file|line|severity|id|message
    template = "{file}|{line}|{severity}|{id}|{message}"
    cmd = [
        cppcheck_exe,
        "--enable=all",
        "--inconclusive",
        "--quiet",
        f"--template={template}",
        "--force"
    ]
    if std:
        cmd += [f"--std={std}"]
    if includes:
        for inc in includes.split(';'):
            inc = inc.strip()
            if inc:
                cmd += ["-I", inc]
    if extra_args:
        # allow arbitrary passthrough args (space-separated)
        cmd += shlex.split(extra_args)
    cmd += [str(target_dir)]
    return cmd

def parse_output(stderr_text: str):
    """
    Parse cppcheck template lines from stderr.
    Template format: file|line|severity|id|message
    """
    findings = []
    for ln in stderr_text.splitlines():
        if not ln.strip():
            continue
        parts = ln.split("|", 4)
        if len(parts) < 5:
            # ignore lines not matching the template
            continue
        file, line, severity, rule_id, message = parts
        try:
            line_n = int(line) if line.isdigit() else None
        except:
            line_n = None
        findings.append({
            "tool": "cppcheck",
            "file": file,
            "line": line_n,
            "severity": severity,
            "id": rule_id,
            "message": message
        })
    return findings

def main():
    ap = argparse.ArgumentParser(description="Run cppcheck and collect JSON findings")
    ap.add_argument("src", help="project root")
    ap.add_argument("out", help="output dir")
    ap.add_argument("--subdir", default="julia_tests", help="subdirectory to scan (default julia_tests)")
    ap.add_argument("--cppcheck", default="cppcheck", help="cppcheck executable")
    ap.add_argument("--includes", default="", help="semicolon-separated include dirs")
    ap.add_argument("--std", default="", help="language standard for cppcheck, e.g. c11, c99, c++11")
    ap.add_argument("--extra-args", default="", help="extra arguments to pass to cppcheck (space-separated)")
    args = ap.parse_args()

    src = Path(args.src).resolve()
    target = (src / args.subdir) if args.subdir and args.subdir != "." else src
    outdir = Path(args.out).resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    out_file = outdir / "cppcheck_findings.json"

    if not target.exists():
        print(f"Target folder {target} does not exist. Writing empty findings.", file=sys.stderr)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"tool": "cppcheck", "findings": []}, f, ensure_ascii=False, indent=2)
        return

    cmd = build_cmd(args.cppcheck, target, args.includes, args.std, args.extra_args)
    print("Running:", " ".join(shlex.quote(x) for x in cmd), file=sys.stderr)

    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except FileNotFoundError:
        msg = f"cppcheck executable '{args.cppcheck}' not found. Install cppcheck or set --cppcheck."
        print(msg, file=sys.stderr)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"tool": "cppcheck", "findings": [{"tool":"cppcheck","description":msg}]}, f, ensure_ascii=False, indent=2)
        return

    stderr = proc.stderr or ""
    findings = parse_output(stderr)

    # фильтруем severity: information и style
    filtered_severities = {"information", "style"}
    before = len(findings)
    findings = [f for f in findings if (f.get("severity") or "").lower() not in filtered_severities]
    filtered = before - len(findings)
    print(f"Filtered {filtered} findings with severity in {', '.join(filtered_severities)}", file=sys.stderr)

    with open(out_file, "w", encoding="utf-8") as fo:
        json.dump({"tool": "cppcheck", "findings": findings}, fo, ensure_ascii=False, indent=2)

    print(f"Wrote {len(findings)} findings to {out_file}", file=sys.stderr)

if __name__ == "__main__":
    main()
