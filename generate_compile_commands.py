#!/usr/bin/env python3
"""
generate_compile_commands.py

Generate a compile_commands.json for a tree of C/C++ files.

Usage:
  python generate_compile_commands.py --src /path/to/project --subdir julia_tests \
      --out compile_commands.json \
      --cflags "-std=c11 -fno-common" \
      --includes "/mnt/c/path/to/julia/src;/mnt/c/path/to/julia/src/support" \
      --defines "JL_DLLEXPORT=;JL_NOTSAFEPOINT=" \
      --cpp   # set if you want to treat .cpp/.cxx files as c++
      --compiler clang

Notes:
 - includes: semicolon-separated list of include directories (or use multiple --includes)
 - defines: semicolon-separated list of defines (e.g. NAME=1 or FLAG=)
 - cflags: extra flags passed to compiler
 - output is a JSON file matching compile_commands.json structure
"""
import argparse
import json
from pathlib import Path
import shlex
import sys

def collect_sources(root: Path, subdir: str, include_exts=None):
    if include_exts is None:
        include_exts = {'.c', '.cpp', '.cc', '.cxx', '.C'}
    start = root / subdir if subdir and subdir != '.' else root
    res = []
    if not start.exists():
        return res
    for p in start.rglob('*'):
        if p.suffix in include_exts:
            res.append(p.resolve())
    return sorted(res)

def mk_command(compiler, file_path: Path, includes, defines, cflags, is_cpp):
    args = [compiler]
    # preserve user cflags (split safely)
    if cflags:
        args += shlex.split(cflags)
    # add language flag if explicit
    if is_cpp:
        # ensure clang++ is used in arguments, but we keep compiler as given
        # user can pass compiler=clang++ or set --cpp flag
        pass
    # includes: -I...
    for inc in includes:
        if inc:
            args.append(f"-I{inc}")
    # defines: -D...
    for d in defines:
        if d:
            args.append(f"-D{d}")
    # compile-only / syntax-only flags (we use -fsyntax-only for analysis-safe)
    # Keep -c in command so tools can reconstruct compile flow; many tools accept both 'command' or 'arguments'
    args.append("-fsyntax-only")
    # add the source file
    args.append(str(file_path))
    return args

def main():
    ap = argparse.ArgumentParser(description="Generate compile_commands.json for a tree of C/C++ files.")
    ap.add_argument("--src", required=True, help="Project root (absolute or relative).")
    ap.add_argument("--subdir", default="julia_tests", help="Subdirectory under src to scan (default julia_tests). Use '.' to scan src itself.")
    ap.add_argument("--out", default="compile_commands.json", help="Output file path (default ./compile_commands.json).")
    ap.add_argument("--includes", default="", help="Semicolon-separated include dirs (or use multiple --includes).")
    ap.add_argument("--defines", default="", help="Semicolon-separated defines (e.g. JL_DLLEXPORT=;JL_NOTSAFEPOINT=).")
    ap.add_argument("--cflags", default="-O0", help="Extra flags string to add to each compile command (default '-O0').")
    ap.add_argument("--compiler", default="clang", help="Compiler executable to record (default clang). Use clang++ for C++ files if desired.")
    ap.add_argument("--cpp", action="store_true", help="Treat .cxx/.cpp/.cc files as C++ (no-op for generation; useful if you want to set compiler to clang++).")
    ap.add_argument("--exts", default="", help="Extra extensions (comma-separated) to include, e.g. .h (not recommended).")
    args = ap.parse_args()

    root = Path(args.src).resolve()
    if not root.exists():
        print("Error: src root does not exist:", root)
        sys.exit(2)

    includes = [p for p in (args.includes.split(';') if args.includes else []) if p]
    includes = [str(Path(x).resolve()) for x in includes]

    defines = [d for d in (args.defines.split(';') if args.defines else []) if d]

    extra_exts = set()
    if args.exts:
        for e in args.exts.split(','):
            e = e.strip()
            if e and not e.startswith('.'):
                e = '.' + e
            if e:
                extra_exts.add(e)

    exts = {'.c', '.cpp', '.cc', '.cxx', '.C'}
    exts |= extra_exts

    sources = collect_sources(root, args.subdir, include_exts=exts)

    cmd_entries = []
    for src_file in sources:
        # decide language: treat file extension to decide compiler flag (not strictly necessary)
        is_cpp = src_file.suffix in {'.cpp', '.cc', '.cxx', '.C'} or args.cpp
        # if user asked for C++ and compiler is clang, you might prefer clang++
        compiler = args.compiler
        if is_cpp and compiler == "clang":
            # keep as-is; user can pass clang++ explicitly if wanted
            pass

        args_list = mk_command(compiler, src_file, includes, defines, args.cflags, is_cpp)
        # two acceptable formats in compile_commands.json: "command" (string) or "arguments" (array).
        # We will emit "arguments" (safer for spaces/escaping).
        entry = {
            "directory": str(root),
            "file": str(src_file),
            "arguments": args_list
        }
        cmd_entries.append(entry)

    out_path = Path(args.out).resolve()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(cmd_entries, f, ensure_ascii=False, indent=2)

    print(f"Wrote compile_commands.json with {len(cmd_entries)} entries to {out_path}")
    if len(cmd_entries) == 0:
        print("Warning: no source files found. Check --src and --subdir parameters.")

if __name__ == "__main__":
    main()
