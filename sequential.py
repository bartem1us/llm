#!/usr/bin/env python3
"""
sequential.py

Sequential Vulnerability Analysis Pipeline with optional local Hugging Face LLM.

Features:
- Runs analyzers defined in config YAML
- Parses outputs (cppcheck, bandit, eslint)
- Aggregates findings
- Optionally uses a local Hugging Face model (hf_local) for LLM prioritization
- Generates JSON and Markdown reports
"""

from __future__ import annotations
import argparse
import os
import subprocess
import sys
import json
from pathlib import Path
from typing import List, Dict, Any, Optional

# YAML
try:
    import yaml
except Exception:
    print("Missing dependency 'pyyaml'. Install with: pip install pyyaml", file=sys.stderr)
    raise

# Optional HF libs
_HF_AVAILABLE = False
try:
    from transformers import AutoTokenizer, AutoModelForCausalLM
    import torch
    _HF_AVAILABLE = True
except Exception:
    _HF_AVAILABLE = False

CONFIG_EXAMPLE = """
analyzers:
  - name: cppcheck
    cmd: "python3 run_cppcheck.py {src} {out} --subdir test_cases --cppcheck cppcheck --includes '/usr/include;{src}/test_cases' --std c11"
    type: json
    output: "{out}/cppcheck_findings.json"
    parser: json

llm:
  provider: hf_local
  model: "mistralai/Mistral-8B-v0"   # or a local path to your model folder
  max_tokens: 1024
  load_in_8bit: true
  chunk_size: 80
"""

# ------------------- Helpers -------------------

def run_cmd(cmd: str, cwd: Optional[str] = None) -> int:
    print(f"[RUN] {cmd}")
    return subprocess.call(cmd, shell=True, cwd=cwd)

def ensure_outdir(outdir: str):
    Path(outdir).mkdir(parents=True, exist_ok=True)

def load_config(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

# ------------------- Parsers -------------------

def parse_cppcheck_xml(xml_path: str) -> List[Dict[str, Any]]:
    import xml.etree.ElementTree as ET
    if not os.path.exists(xml_path):
        return []
    try:
        tree = ET.parse(xml_path)
    except Exception:
        return []
    root = tree.getroot()
    results = []
    for error in root.findall('errors/error'):
        entry = {
            'tool': 'cppcheck',
            'id': error.attrib.get('id'),
            'severity': error.attrib.get('severity'),
            'msg': error.attrib.get('msg'),
            'verbose': error.attrib.get('verbose'),
            'locations': []
        }
        for loc in error.findall('location'):
            entry['locations'].append({
                'file': loc.attrib.get('file'),
                'line': loc.attrib.get('line')
            })
        results.append(entry)
    return results

def parse_bandit_json(path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    results = []
    for item in data.get('results', []):
        results.append({
            'tool': 'bandit',
            'test_name': item.get('test_name'),
            'issue_text': item.get('issue_text'),
            'severity': item.get('issue_severity'),
            'confidence': item.get('issue_confidence'),
            'file': item.get('filename'),
            'line': item.get('line_number')
        })
    return results

def parse_generic_json(path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    # normalise a few common shapes
    if isinstance(data, dict) and 'results' in data and isinstance(data['results'], list):
        return data['results']
    if isinstance(data, dict) and 'findings' in data and isinstance(data['findings'], list):
        return data['findings']
    if isinstance(data, list):
        return data
    return [data]

PARSER_REGISTRY = {
    'cppcheck_xml': parse_cppcheck_xml,
    'bandit_json': parse_bandit_json,
    'json': parse_generic_json,
}

# ------------------- Analyzer Runner -------------------

def run_analyzers(analyzers: List[Dict[str, Any]], src: str, outdir: str) -> List[Dict[str, Any]]:
    all_findings: List[Dict[str, Any]] = []
    for a in analyzers:
        cmd_template = a.get('cmd')
        parser_key = a.get('parser') or a.get('type')
        output_path = a.get('output')
        if cmd_template:
            cmd = cmd_template.format(src=src, out=outdir)
            rc = run_cmd(cmd)
            if rc != 0:
                print(f"[WARN] Analyzer {a.get('name')} exited with code {rc}")
        parsed: List[Dict[str, Any]] = []
        if output_path:
            outpath = output_path.format(src=src, out=outdir)
            parser = PARSER_REGISTRY.get(parser_key)
            if parser:
                parsed = parser(outpath)
            elif outpath.endswith('.json'):
                parsed = parse_generic_json(outpath)
        all_findings.extend(parsed)
    return all_findings

# ------------------- LLM Integration (HF local) -------------------

# model singletons to avoid reloading
_HF_TOKENIZER: Optional[AutoTokenizer] = None
_HF_MODEL: Optional[AutoModelForCausalLM] = None

def init_hf_model(model_name: str, load_in_8bit: bool = True):
    global _HF_TOKENIZER, _HF_MODEL
    if not _HF_AVAILABLE:
        raise RuntimeError("Hugging Face libraries not available. Install transformers and torch.")
    if _HF_MODEL is not None:
        return
    # load tokenizer and model
    print(f"[HF] Loading model {model_name} (8bit={load_in_8bit}) ...")
    _HF_TOKENIZER = AutoTokenizer.from_pretrained(model_name, use_fast=True)
    # determine kwargs for from_pretrained
    kwargs = {"device_map": "auto", "low_cpu_mem_usage": True}
    if load_in_8bit:
        # bitsandbytes must be installed for load_in_8bit
        kwargs["load_in_8bit"] = True
    # try to set dtype automatically if CUDA available
    try:
        if torch.cuda.is_available():
            kwargs["torch_dtype"] = torch.float16
    except Exception:
        pass
    _HF_MODEL = AutoModelForCausalLM.from_pretrained(model_name, **kwargs)
    _HF_MODEL.eval()
    print("[HF] Model loaded.")

def _simplify_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    simplified = []
    for f in findings:
        file = f.get("file")
        line = f.get("line")
        if not file and isinstance(f.get("locations"), list) and f.get("locations"):
            loc0 = f["locations"][0]
            file = loc0.get("file")
            line = line or loc0.get("line")
        simplified.append({
            "tool": f.get("tool"),
            "id": f.get("id") or f.get("test_name") or f.get("ruleId"),
            "severity": f.get("severity"),
            "file": file,
            "line": line,
            "message": f.get("message") or f.get("msg") or f.get("issue_text")
        })
    return simplified

def _chunk_list(lst: List, n: int):
    for i in range(0, len(lst), n):
        yield lst[i:i+n]

def call_llm_summarize(findings: List[Dict[str, Any]], llm_cfg: Dict[str, Any]) -> str:
    """
    Summarize findings using local HF LLM if configured and available.
    Falls back to local summary text if LLM not available or fails.
    """
    # fallback local summary
    def local_summary() -> str:
        by_tool = {}
        for f in findings:
            t = f.get('tool', 'unknown')
            by_tool.setdefault(t, 0)
            by_tool[t] += 1
        lines = ["Local summary (no LLM):"]
        for t, c in by_tool.items():
            lines.append(f" - {t}: {c} findings")
        lines.append("Top 10 findings (raw):")
        for f in findings[:10]:
            lines.append(json.dumps(f, ensure_ascii=False))
        return "\n".join(lines)

    if not findings:
        return "No findings detected by analyzers."

    provider = llm_cfg.get("provider")
    if provider != "hf_local":
        return local_summary()

    if not _HF_AVAILABLE:
        return local_summary()

    model_name = llm_cfg.get("model", "mistralai/Mistral-8B-v0")
    max_tokens = int(llm_cfg.get("max_tokens", 1024))
    chunk_size = int(llm_cfg.get("chunk_size", 80))
    load_in_8bit = bool(llm_cfg.get("load_in_8bit", True))

    try:
        init_hf_model(model_name, load_in_8bit=load_in_8bit)
    except Exception as e:
        print(f"[HF] Failed to load model: {e}", file=sys.stderr)
        return local_summary()

    global _HF_TOKENIZER, _HF_MODEL
    if _HF_MODEL is None or _HF_TOKENIZER is None:
        return local_summary()

    simplified = _simplify_findings(findings)

    reports: List[str] = []
    # Build prompt template (RU) — you may change language
    prompt_prefix = (
        "Вы — опытный инженер по безопасности. По списку находок статических анализаторов:\n"
        "- сгруппируйте похожие находки и уберите дубликаты;\n"
        "- оцените приоритет (Critical/High/Medium/Low) и кратко опишите риск;\n"
        "- для каждой группы дайте конкретные шаги по исправлению (по возможности с примерами).\n"
        "Выдайте отчёт в Markdown с разделами и пометками приоритета.\n\n"
    )

    for chunk in _chunk_list(simplified, chunk_size):
        prompt = prompt_prefix + "Findings:\n" + json.dumps(chunk, ensure_ascii=False, indent=2) + "\n\nReport:\n"
        # tokenize and run
        try:
            inputs = _HF_TOKENIZER(prompt, return_tensors="pt")
            # move tensors to model device
            device = next(_HF_MODEL.parameters()).device
            inputs = {k: v.to(device) for k, v in inputs.items()}
            with torch.no_grad():
                out = _HF_MODEL.generate(
                    **inputs,
                    max_new_tokens=max_tokens,
                    do_sample=False,
                    temperature=0.0,
                    eos_token_id=_HF_TOKENIZER.eos_token_id
                )
            text = _HF_TOKENIZER.decode(out[0], skip_special_tokens=True)
            # trim prompt echo if present
            if prompt.strip() in text:
                text = text.split(prompt.strip(), 1)[-1].strip()
            reports.append(text.strip())
        except Exception as e:
            print(f"[HF] generation failed for chunk: {e}", file=sys.stderr)
            # on failure, fall back to textual summary of chunk
            reports.append("LLM generation failed for this chunk. Findings (raw):\n" + json.dumps(chunk, ensure_ascii=False, indent=2))

    full_report = "\n\n---\n\n".join(reports)
    return full_report if full_report else local_summary()

# ------------------- Save Reports -------------------

def save_reports(findings: List[Dict[str, Any]], outdir: str, llm_text: Optional[str] = None):
    ensure_outdir(outdir)
    findings_path = os.path.join(outdir, "findings.json")
    with open(findings_path, "w", encoding="utf-8") as f:
        json.dump(findings, f, ensure_ascii=False, indent=2)

    report_path = os.path.join(outdir, "report.md")
    md_lines = ["# Vulnerability Report\n"]
    md_lines.append(f"Generated findings: {len(findings)}\n")
    md_lines.append("## Findings (raw)\n")
    for i, fnd in enumerate(findings, 1):
        ident = fnd.get('id') or fnd.get('test_name') or fnd.get('ruleId') or ""
        md_lines.append(f"### {i}. {fnd.get('tool', 'unknown')} - {ident}\n")
        md_lines.append("```json")
        md_lines.append(json.dumps(fnd, ensure_ascii=False, indent=2))
        md_lines.append("```\n")
    if llm_text:
        md_lines.append("## LLM Summary and Recommendations\n")
        md_lines.append(llm_text)

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))
    print(f"[INFO] Reports written to {outdir} (findings.json, report.md)")

# ------------------- Main -------------------

def main():
    parser = argparse.ArgumentParser(description="Sequential Vulnerability Analysis with optional local HF LLM")
    parser.add_argument("--config", "-c", default=None, help="YAML config file")
    parser.add_argument("--src", "-s", required=True, help="Source code directory")
    parser.add_argument("--out", "-o", default="./reports", help="Output directory")
    parser.add_argument("--no-llm", action="store_true", help="Do not run LLM")
    args = parser.parse_args()

    cfg = load_config(args.config) if args.config else {}
    analyzers = cfg.get("analyzers", [])
    llm_cfg = cfg.get("llm", {})

    if not analyzers:
        print("No analyzers configured. Example config:")
        print(CONFIG_EXAMPLE)
        sys.exit(1)

    src = os.path.abspath(args.src)
    outdir = os.path.abspath(args.out)
    ensure_outdir(outdir)

    findings = run_analyzers(analyzers, src, outdir)
    print(f"[INFO] Collected {len(findings)} findings.")

    llm_text = None
    if not args.no_llm:
        try:
            llm_text = call_llm_summarize(findings, llm_cfg)
        except Exception as e:
            print(f"[ERROR] LLM summarization failed: {e}", file=sys.stderr)
            llm_text = None

    save_reports(findings, outdir, llm_text)

if __name__ == "__main__":
    main()
