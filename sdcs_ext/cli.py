"""CLI for sdcs_ext (`scales audit`): Layer A static checks, Layer B --mutate, Gate-D log distiller, Layer C offline packet."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from runner.workspace_intel import _strip_and_inspect_rt_source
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
VACUOUS_BOT_REQ_RE = re.compile(r"\brequires\s*\{\s*\(*\s*⊥\s*\)*\s*\}")
MULTILINE_VACUOUS_BLOCK_RE = re.compile(
    r"\b(?:ensures(?:\s+(?:ok|err))?|requires)\s*\{\s*\(*\s*⊤(?:\s*×\s*\(*\s*⊤\s*\)*)*\s*\)*\s*\}",
    re.DOTALL,
)
MULTILINE_VACUOUS_EQ_RE = re.compile(r"=\s*\n\s*\(*\s*⊤\s*\)*\s*(?:\n|$)")
SHADOW_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)(?:\s*\(\s*|\s+)([A-Z][A-Z0-9_]+)(?![A-Za-z0-9_.:])")
PATTERN_TRAP_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+([0-9]+(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)|-[0-9]+)"
)
PATTERN_PATH_ARM_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+([A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)[^;\n]*↦"
)
PATTERN_QUOTED_TRAP_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+(?:'[^'\n]*'|\"[^\"\n]*\")")
UNSAFE_EXTERN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:unsafe\s*\{|extern\s+\")")
OOM_ESCAPE_RE = re.compile(r"\b(?:from_elem\s*\([^)]*,\s*(?:!0|usize::MAX)\s*\)|out_of_memory\s*\(\s*\))")
CLAUSE_HEAD_RE = re.compile(r"\b(requires|ensures|always|spec)(?:\s+(ok|err|io))?\s*\{")
FN_HEADER_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(")
SPACELESS_OP_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_]*\+[0-9]|[0-9]\+[A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*∷\[)")
_OPAQUE_TYPE_NAMES = (
    r"Cell|RefCell|OnceCell|OnceLock|LazyCell|LazyLock|Mutex|RwLock|UnsafeCell|MaybeUninit|Weak|Waker|"
    r"Atomic(?:Bool|I8|I16|I32|I64|Isize|U8|U16|U32|U64|Usize|Ptr)"
)
OPAQUE_EQ_RE = re.compile(rf"\b(?:{_OPAQUE_TYPE_NAMES})\b[^;\n]*≡|≡[^;\n]*\b(?:{_OPAQUE_TYPE_NAMES})\b")
OPAQUE_PARAM_RE = re.compile(
    rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:&\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s+)?(?:mut\s+)?)?(?:(?:[A-Za-z_][A-Za-z0-9_]*::)+)?(?:{_OPAQUE_TYPE_NAMES})\b"
)
CLOSURE_MACRO_CONTRACT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*!\s*\([^)]*\|[^|]*\|[^)]*\b(?:spec|requires|ensures)\s*\{", re.DOTALL)
MIXED_SCRIPT_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9_\u0370-\u03ff\u0400-\u04ff]*[A-Za-z])(?=[A-Za-z0-9_\u0370-\u03ff\u0400-\u04ff]*[\u0370-\u03ff\u0400-\u04ff])[A-Za-z0-9_\u0370-\u03ff\u0400-\u04ff]+\b")
ANTT_HOLE_RE = re.compile(r"(?<![A-Za-z0-9_])\?(?![A-Za-z0-9_])")
ANTT_TAB_DASH_RE = re.compile(r"[\t\u00a0]--")
RUST_DIALECT_RE = re.compile(r"#!\s*\[\s*(?:r#)?dialect\s*\(\s*(?:r#)?Rust\s*\)\s*\]")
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


def _strip_antt_comments(spec_text: str) -> str:
    """Strip nested AnTT {- ... -} block comments and space/BOL `--` line comments while preserving newlines."""
    out: list[str] = []
    n = len(spec_text)
    i = 0
    depth = 0
    while i < n:
        ch = spec_text[i]
        if depth > 0:
            if ch == "{" and i + 1 < n and spec_text[i + 1] == "-":
                depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and i + 1 < n and spec_text[i + 1] == "}":
                depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if ch == "{" and i + 1 < n and spec_text[i + 1] == "-":
            depth = 1
            out.append("  ")
            i += 2
            continue
        # AnTT line comments only begin at BOL or after ASCII space (not after tab/NBSP or identifier chars)
        if ch == "-" and i + 1 < n and spec_text[i + 1] == "-" and (i == 0 or spec_text[i - 1] in ("\n", " ")):
            while i < n and spec_text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_comments_and_strings(spec_text: str, is_antt: bool = False) -> tuple[list[str], list[str]]:
    if is_antt:
        stripped = _strip_antt_comments(spec_text)
        return [ln.rstrip("\r") for ln in stripped.split("\n")], []
    cleaned, lex_errs = _strip_and_inspect_rt_source(spec_text, source_label="<spec>")
    return [ln.rstrip("\r") for ln in cleaned.split("\n")], lex_errs


def _looks_like_antt(spec_text: str, filename: str = "") -> bool:
    if filename.endswith(".antt"):
        return True
    if filename.endswith((".rt", ".rs")):
        return False
    # Heuristic fallback when scan_layer_a(text) is called directly without filename
    has_rt = bool(re.search(r"\b(?:pub\s+)?fn\s+[A-Za-z_]", spec_text))
    has_antt = bool(re.search(r"^(?:from\s+\S+\s+use|abbrev\s+pub|pub\s+from\s+|data\s+pub|record\s+pub)\b", spec_text, re.MULTILINE))
    return has_antt and not has_rt


def _iter_balanced_clauses(text: str) -> list[tuple[str, str, str, int]]:
    """Extract (kind, qualifier, body, start_offset) for requires/ensures/always/spec blocks with nested brace support."""
    out: list[tuple[str, str, str, int]] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = CLAUSE_HEAD_RE.search(text, pos)
        if not m:
            break
        kind = m.group(1)
        qual = m.group(2) or ""
        brace_open = m.end() - 1
        depth = 1
        k = brace_open + 1
        while k < n and depth > 0:
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
            k += 1
        body = text[brace_open + 1 : k - 1] if depth == 0 else text[brace_open + 1 :]
        out.append((kind, qual, body, m.start()))
        pos = k
    return out


def _extract_fn_spans(text: str) -> list[tuple[str, str, int, int]]:
    """Return (fn_name, params_text, header_start, next_fn_start) for scoping per-function opaque params and IO clauses."""
    matches = list(FN_HEADER_RE.finditer(text))
    spans: list[tuple[str, str, int, int]] = []
    n = len(text)
    for idx, m in enumerate(matches):
        fn_name = m.group(1)
        paren_open = m.end() - 1
        depth = 1
        k = paren_open + 1
        while k < n and depth > 0:
            if text[k] == "(":
                depth += 1
            elif text[k] == ")":
                depth -= 1
            k += 1
        params_text = text[paren_open + 1 : k - 1] if depth == 0 else ""
        end_pos = matches[idx + 1].start() if idx + 1 < len(matches) else n
        spans.append((fn_name, params_text, m.start(), end_pos))
    return spans


def scan_layer_a(spec_text: str, filename: str = "") -> list[str]:
    """Deterministic Layer A threat-model scan for vacuous contracts, binder traps, OOM/IO loopholes, and lexer cheats."""
    findings: list[str] = []
    is_antt = _looks_like_antt(spec_text, filename)
    cleaned_lines, lex_errs = _strip_comments_and_strings(spec_text, is_antt=is_antt)
    for err in lex_errs:
        findings.append(f"LEXER_SECURITY: {err}")

    raw_lines = [ln.rstrip("\r") for ln in spec_text.split("\n")]
    for idx, code in enumerate(cleaned_lines, 1):
        if VACUOUS_EQ_RE.search(code) or VACUOUS_BRACE_RE.search(code) or VACUOUS_BOT_REQ_RE.search(code):
            findings.append(f"VACUOUS_SPEC line {idx}: vacuous ⊤ postcondition or ⊥ precondition detected")
        for m in SHADOW_RE.finditer(code):
            findings.append(f"PATTERN_SHADOW line {idx}: unqualified uppercase binding `{m.group(1)}`")
        for m in PATTERN_TRAP_RE.finditer(code):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: literal pattern `{m.group(1)}` binds instead of matching")
        for m in PATTERN_PATH_ARM_RE.finditer(code):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: Rust path `{m.group(1)}` in AnTT `↦` arm binds instead of matching")
        if PATTERN_QUOTED_TRAP_RE.search(raw_lines[idx - 1] if idx - 1 < len(raw_lines) else "") and re.search(
            r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+", code
        ):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: quoted char/string literal after Some/Ok/Err binds instead of matching")
        if not is_antt and UNSAFE_EXTERN_RE.search(code):
            findings.append(f"UNSAFE_OR_EXTERN line {idx}: raw unsafe/extern block detected")
        if not is_antt and RUST_DIALECT_RE.search(code):
            findings.append(f"AMBIENT_UNCONFINED line {idx}: #![dialect(Rust)] makes unmarked functions unconfined by default")
        if not is_antt and OOM_ESCAPE_RE.search(code):
            findings.append(f"OOM_ESCAPE line {idx}: forced OOM/abort call bypasses postcondition verification")
        if is_antt and OPAQUE_EQ_RE.search(code):
            findings.append(f"OPAQUE_EQUALITY line {idx}: propositional ≡ on interior-mutable/opaque type is vacuous")
        for m in MIXED_SCRIPT_TOKEN_RE.finditer(code):
            findings.append(f"MIXED_SCRIPT_HOMOGLYPH line {idx}: mixed Latin/Cyrillic/Greek identifier `{m.group(0)}`")
        if is_antt and ANTT_HOLE_RE.search(code):
            findings.append(f"PROOF_HOLE_PRESENT line {idx}: unresolved AnTT `?` proof hole detected")
        if is_antt and ANTT_TAB_DASH_RE.search(raw_lines[idx - 1] if idx - 1 < len(raw_lines) else ""):
            findings.append(f"ANTT_TAB_DASH_TRAP line {idx}: tab/NBSP before `--` is parsed as code, not an AnTT comment")

    joined = "\n".join(cleaned_lines)
    if (MULTILINE_VACUOUS_BLOCK_RE.search(joined) or MULTILINE_VACUOUS_EQ_RE.search(joined)) and not any(
        f.startswith("VACUOUS_SPEC") for f in findings
    ):
        findings.append("VACUOUS_SPEC multiline: vacuous multi-line `= ⊤` or `ensures/requires { ⊤ }` block detected")

    if not is_antt:
        fn_spans = _extract_fn_spans(joined)
        fn_io_req_ens: dict[str, bool] = {}
        fn_io_always: dict[str, bool] = {}

        def _owner_fn(offset: int) -> tuple[str, set[str]]:
            for fn_name, params_text, start, end in fn_spans:
                if start <= offset < end:
                    return fn_name, {m.group(1) for m in OPAQUE_PARAM_RE.finditer(params_text)}
            return "", set()

        for kind, qual, body, start_off in _iter_balanced_clauses(joined):
            owner_name, owner_opaque = _owner_fn(start_off)
            if kind == "requires" and ".new" in body and not (
                (".old" in body or ".post" in body) and ("→" in body or "->" in body)
            ):
                findings.append("PROPHECY_IN_PRECONDITION: `.new` borrow-end value inside `requires` makes contract vacuous")
            if "--" in body:
                findings.append("INLINE_CLAUSE_TRUNCATION: `--` inside Rattle contract block truncates remainder of clause")
            if SPACELESS_OP_RE.search(body):
                findings.append("SPACELESS_CONTRACT_OP: unspaced operator (`n+1` or `x∷[]`) in contract parses as a single identifier")
            if OPAQUE_EQ_RE.search(body):
                findings.append("OPAQUE_EQUALITY: propositional ≡ on interior-mutable/opaque type inside contract is vacuous")
            for pname in sorted(owner_opaque):
                if re.search(rf"\b{re.escape(pname)}(?:\.(?:old|new))?\s*≡|≡\s*{re.escape(pname)}\b", body):
                    findings.append(
                        f"OPAQUE_EQUALITY: propositional ≡ on opaque/interior-mutable binding `{pname}` is vacuous"
                    )
            if kind == "spec" and re.search(r"\brequires\b", body) and re.search(r"\bensures\b", body):
                findings.append("SILENT_TOTAL_DROP: `spec { ... requires ... ensures ... }` overrides crate-level `#![total]`/`#![never_panics]`")
            if qual == "io" and owner_name and owner_name != "main":
                if kind in ("requires", "ensures"):
                    fn_io_req_ens[owner_name] = True
                elif kind == "always":
                    fn_io_always[owner_name] = True

        for fn_name in sorted(fn_io_req_ens):
            if not fn_io_always.get(fn_name, False):
                findings.append(
                    f"UNCONSTRAINED_IO: function `{fn_name}` uses `requires io` / `ensures io` without `always io`"
                )
        if CLOSURE_MACRO_CONTRACT_RE.search(joined):
            findings.append("CLOSURE_CONTRACT_IN_MACRO: closure contract inside macro call is silently dropped if macro discards argument")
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

    layer_a_findings = scan_layer_a(spec_text, filename=str(args.spec))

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
