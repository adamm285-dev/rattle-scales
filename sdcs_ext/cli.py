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

MAX_AUDIT_FILE_BYTES = 2 * 1024 * 1024
VACUOUS_EQ_RE = re.compile(r"=\s*\(*\s*⊤\s*\)*\s*$")
VACUOUS_BRACE_RE = re.compile(r"\{\s*\(*\s*⊤(?:\s*×\s*\(*\s*⊤\s*\)*)*\s*\)*\s*\}")
MULTILINE_VACUOUS_BLOCK_RE = re.compile(
    r"\b(?:ensures(?:\s+(?:ok|err))?|requires)\s*\{\s*\(*\s*⊤(?:\s*×\s*\(*\s*⊤\s*\)*)*\s*\)*\s*\}",
    re.DOTALL,
)
MULTILINE_VACUOUS_EQ_RE = re.compile(r"=\s*\n\s*\(*\s*⊤\s*\)*\s*(?:\n|$)")
SHADOW_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)(?:\s*\(\s*|\s+)([A-Z][A-Z0-9_]+)(?![A-Za-z0-9_.:])")
UNSAFE_EXTERN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:unsafe\s*\{|extern\s+\")")
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
CI_NEGATED_RE = re.compile(
    r"(?i)\b(?:no|0|zero|without|none)\s+(?:confirmed\s+)?(?:critical|high)(?:\s*(?:or|/|and)\s*(?:critical|high))?\b"
)
CI_SEVERITY_HIT_RE = re.compile(
    r"(?i)(?:^\s*(?:[-*#>]+\s*)?(?:\*\*)?(?:\[(?:CRITICAL|HIGH)\]|(?:severity\s*:\s*|finding[^:\n]*:\s*)?(?:CRITICAL|HIGH)\b\s*[:\-\]])|\bseverity\s*:\s*(?:\*\*)?(?:CRITICAL|HIGH)\b|\[(?:CRITICAL|HIGH)\])"
)


def _read_bounded_audit_file(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"scales audit: refusing symlink input: {path}")
    size = path.stat().st_size
    if size > MAX_AUDIT_FILE_BYTES:
        raise ValueError(f"scales audit: input file exceeds {MAX_AUDIT_FILE_BYTES} bytes: {path}")
    return path.read_text(encoding="utf-8")


def _strip_comments_and_strings(spec_text: str) -> list[str]:
    no_blocks = BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), spec_text)
    cleaned_lines: list[str] = []
    for raw in no_blocks.splitlines():
        stripped = raw.strip()
        if stripped.startswith(("--", "//")):
            cleaned_lines.append("")
            continue
        code = STRING_RE.sub('""', raw)
        for marker in ("--", "//"):
            pos = code.find(marker)
            if pos != -1:
                code = code[:pos]
        cleaned_lines.append(code)
    return cleaned_lines


def scan_layer_a(spec_text: str) -> list[str]:
    """Deterministic Layer A scan for vacuous ⊤ contracts, unqualified uppercase pattern bindings, and unsafe/extern."""
    findings: list[str] = []
    cleaned_lines = _strip_comments_and_strings(spec_text)
    for idx, code in enumerate(cleaned_lines, 1):
        if VACUOUS_EQ_RE.search(code) or VACUOUS_BRACE_RE.search(code):
            findings.append(f"VACUOUS_SPEC line {idx}: vacuous ⊤ postcondition/spec detected")
        for m in SHADOW_RE.finditer(code):
            findings.append(f"PATTERN_SHADOW line {idx}: unqualified uppercase binding `{m.group(1)}`")
        if UNSAFE_EXTERN_RE.search(code):
            findings.append(f"UNSAFE_OR_EXTERN line {idx}: raw unsafe/extern block detected")

    joined = "\n".join(cleaned_lines)
    if (MULTILINE_VACUOUS_BLOCK_RE.search(joined) or MULTILINE_VACUOUS_EQ_RE.search(joined)) and not any(
        f.startswith("VACUOUS_SPEC") for f in findings
    ):
        findings.append("VACUOUS_SPEC multiline: vacuous multi-line `= ⊤` or `ensures/requires { ⊤ }` block detected")
    return findings


def verdict_has_high_or_critical(verdict_text: str | None) -> bool:
    """Return True only on non-negated CRITICAL/HIGH severity findings (ignores 'No CRITICAL or HIGH issues')."""
    if not verdict_text:
        return False
    for line in verdict_text.splitlines():
        if CI_NEGATED_RE.search(line):
            continue
        if CI_SEVERITY_HIT_RE.search(line):
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scales audit")
    parser.add_argument("--profile", choices=["general", "defi"], default="general")
    parser.add_argument("--agent", action="store_true", help="Emit offline Cold-Audit Packet Markdown (compact for agents)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output")
    parser.add_argument("--diff", type=Path, help="Optional path to Scales.lock contract diff file")
    parser.add_argument("--mutate", action="store_true", help="Run Layer B semantic mutation audit against --theorem-cmd")
    parser.add_argument("--theorem-cmd", default="", help="Prover command string for --mutate (e.g. 'rattle theorem ...')")
    parser.add_argument("--cache-target", default="build/audit.theorem.cache", help="Validated build/*.cache path to purge per mutant")
    parser.add_argument("--use-wsl", action="store_true", help="Force running --mutate theorem command inside WSL2")
    parser.add_argument("--distill-log", type=Path, help="Run Gate-D AnTT proof-error distiller on a raw log file")
    parser.add_argument("--archive-log", type=Path, default=Path("build/antt_raw.log"), help="Archive destination for --distill-log")
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root for Gate-D lemma auto-hints")
    parser.add_argument("--ci-endpoint", default="", help="Optional headless CI OpenAI-compatible URL")
    parser.add_argument("--model", default="gemma4-26b:latest")
    parser.add_argument("--spec", type=Path, help="Path to .rt, .rs, or .antt file to audit")
    args = parser.parse_args(argv)

    if args.distill_log:
        if not args.distill_log.is_file():
            print(f"scales audit: log file not found: {args.distill_log}", file=sys.stderr)
            return 2
        try:
            raw_log = _read_bounded_audit_file(args.distill_log)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        ws_dir = args.workspace if args.workspace is not None else Path.cwd()
        report = distill_antt_log(raw_log, args.archive_log, workspace_dir=ws_dir)
        print(report.to_json() if args.as_json else report.to_agent_summary())
        return 0 if report.status == "PASS" else 1

    if not args.spec or not args.spec.is_file():
        print("scales audit: provide --spec <path> (or --distill-log <path>)", file=sys.stderr)
        return 2
    if args.diff is not None and not args.diff.is_file():
        print(f"scales audit: --diff file not found: {args.diff}", file=sys.stderr)
        return 2

    try:
        spec_text = _read_bounded_audit_file(args.spec)
        diff_text = _read_bounded_audit_file(args.diff) if args.diff is not None else ""
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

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
            use_wsl=(True if args.use_wsl else None),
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
        return 1 if (verdict_has_high_or_critical(verdict_text) or layer_a_findings or surviving_mutants) else 0

    if args.as_json:
        print(json.dumps(packet, indent=2))
    else:
        print(format_cold_audit_markdown(packet))
    if surviving_mutants or layer_a_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
