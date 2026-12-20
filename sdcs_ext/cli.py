"""CLI for sdcs_ext (`scales audit`): Layer A static checks, Layer B --mutate, Gate-D log distiller, Layer C offline packet."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from sdcs_ext.gate_d import distill_antt_log
from sdcs_ext.mutate import run_mutation_audit
from sdcs_ext.red_audit import (
    build_cold_audit_packet,
    format_cold_audit_markdown,
    run_ci_endpoint_audit,
)

VACUOUS_EQ_RE = re.compile(r"=\s*\(?⊤\)?")
VACUOUS_BRACE_RE = re.compile(r"\{\s*⊤(?:\s*×\s*⊤)*\s*\}")
SHADOW_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)(?:\s+|\(\s*)([A-Z][A-Z0-9_]+)\b")
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')
CI_FAIL_RE = re.compile(r"\b(?:CRITICAL|HIGH)\b")


def scan_layer_a(spec_text: str) -> list[str]:
    """Deterministic Layer A scan for vacuous `= ⊤` / `{ ⊤ }` specs and unqualified uppercase pattern bindings."""
    findings: list[str] = []
    cleaned_lines: list[str] = []
    for idx, raw in enumerate(spec_text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("--") or stripped.startswith("//"):
            cleaned_lines.append("")
            continue
        code = STRING_RE.sub('""', raw)
        for marker in ("--", "//"):
            pos = code.find(marker)
            if pos != -1:
                code = code[:pos]
        cleaned_lines.append(code)
        if VACUOUS_EQ_RE.search(code) or VACUOUS_BRACE_RE.search(code):
            findings.append(f"VACUOUS_SPEC line {idx}: vacuous ⊤ postcondition/spec detected")
        for m in SHADOW_RE.finditer(code):
            findings.append(f"PATTERN_SHADOW line {idx}: unqualified uppercase binding `{m.group(1)}`")

    joined = "\n".join(cleaned_lines)
    if re.search(r"\b(?:ensures|requires)\s*\{\s*⊤(?:\s*×\s*⊤)*\s*\}", joined, re.S):
        if not any(f.startswith("VACUOUS_SPEC") for f in findings):
            findings.append("VACUOUS_SPEC multiline: vacuous multi-line `ensures/requires { ⊤ }` block detected")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scales audit")
    parser.add_argument("--profile", choices=["general", "defi"], default="general")
    parser.add_argument("--agent", action="store_true", help="Emit offline Cold-Audit Packet Markdown (compact for agents)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output")
    parser.add_argument("--diff", type=Path, help="Optional path to Scales.lock contract diff file")
    parser.add_argument("--mutate", action="store_true", help="Run Layer B semantic mutation audit against --theorem-cmd")
    parser.add_argument("--theorem-cmd", default="", help="Prover command string for --mutate (e.g. 'rattle theorem ...')")
    parser.add_argument("--cache-target", default="build/audit.theorem.cache", help="Validated build/*.cache path to purge per mutant")
    parser.add_argument("--use-wsl", action="store_true", help="Run --mutate theorem command inside WSL2")
    parser.add_argument("--distill-log", type=Path, help="Run Gate-D AnTT proof-error distiller on a raw log file")
    parser.add_argument("--archive-log", type=Path, default=Path("build/antt_raw.log"), help="Archive destination for --distill-log")
    parser.add_argument("--ci-endpoint", default="", help="Optional headless CI OpenAI-compatible URL")
    parser.add_argument("--model", default="gemma4-26b:latest")
    parser.add_argument("--spec", type=Path, help="Path to .rt or .antt file to audit")
    args = parser.parse_args(argv)

    if args.distill_log:
        if not args.distill_log.is_file():
            print(f"scales audit: log file not found: {args.distill_log}", file=sys.stderr)
            return 2
        report = distill_antt_log(args.distill_log.read_text(encoding="utf-8"), args.archive_log)
        print(report.to_json() if args.as_json else report.to_agent_summary())
        return 0 if report.status == "PASS" else 1

    if not args.spec or not args.spec.is_file():
        print("scales audit: provide --spec <path> (or --distill-log <path>)", file=sys.stderr)
        return 2

    spec_text = args.spec.read_text(encoding="utf-8")
    diff_text = args.diff.read_text(encoding="utf-8") if (args.diff and args.diff.is_file()) else ""
    layer_a_findings = scan_layer_a(spec_text)

    surviving_mutants: list[str] = []
    if args.mutate:
        if not args.theorem_cmd.strip():
            print("scales audit: --mutate requires --theorem-cmd '<rattle theorem ...>'", file=sys.stderr)
            return 2
        results = run_mutation_audit(
            args.spec,
            shlex.split(args.theorem_cmd),
            args.cache_target,
            use_wsl=args.use_wsl,
        )
        for r in results:
            if r.status == "SURVIVED":
                surviving_mutants.append(f"{r.mutant_id} {r.rule} line {r.line_no} (exit={r.exit_code})")

    packet = build_cold_audit_packet(
        spec_text,
        profile=args.profile,
        contract_diff=diff_text,
        layer_a_findings=layer_a_findings,
        surviving_mutants=surviving_mutants,
    )
    if args.ci_endpoint:
        verdict_text = run_ci_endpoint_audit(packet, ci_endpoint=args.ci_endpoint, model=args.model)
        print(verdict_text)
        return 1 if CI_FAIL_RE.search(verdict_text) else 0

    if args.as_json:
        print(json.dumps(packet, indent=2))
    else:
        print(format_cold_audit_markdown(packet))
    if surviving_mutants or layer_a_findings:
        return 1 if args.mutate else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
