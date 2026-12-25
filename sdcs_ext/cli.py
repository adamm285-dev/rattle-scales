"""CLI for sdcs_ext (`scales audit`): Layer A static checks, Layer B --mutate, Gate-D log distiller, Layer C offline packet."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from runner.attest import run_proved_source_gate
from runner.os_layer import _is_symlink_or_junction
from runner.workspace_intel import (
    _attr_enables_rust_dialect,
    _strip_and_inspect_rt_source,
)
from sdcs_ext.gate_d import distill_antt_log
from sdcs_ext.mutate import format_mutation_pr_table, run_mutation_audit
from sdcs_ext.red_audit import (
    build_cold_audit_packet,
    format_cold_audit_markdown,
    format_sarif_report,
    run_ci_endpoint_audit,
)

MAX_AUDIT_FILE_BYTES = 2 * 1024 * 1024
VACUOUS_EQ_RE = re.compile(r"=\s*\(*\s*(?:⊤|¬\s*⊥)(?:\s*×\s*\(*\s*(?:⊤|¬\s*⊥)\s*\)*)*\s*\)*\s*$")
VACUOUS_BRACE_RE = re.compile(r"\{\s*\(*\s*(?:⊤|¬\s*⊥)(?:\s*×\s*\(*\s*(?:⊤|¬\s*⊥)\s*\)*)*\s*\)*\s*\}")
VACUOUS_BOT_REQ_RE = re.compile(
    r"\b(?:requires|total_if)(?:\s+[A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?)?\s*\{\s*\(*\s*(?:⊥|¬\s*⊤)(?:\s*×\s*\(*\s*(?:⊥|¬\s*⊤)\s*\)*)*\s*\)*\s*\}"
)
MULTILINE_VACUOUS_BLOCK_RE = re.compile(
    r"\b(?:ensures(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s+[A-Za-z_][A-Za-z0-9_]*)?|requires(?:\s+[A-Za-z_][A-Za-z0-9_]*)?|panics_only_if(?:\s+[A-Za-z_][A-Za-z0-9_]*)?)\s*\{\s*\(*\s*(?:⊤|¬\s*⊥)(?:\s*×\s*\(*\s*(?:⊤|¬\s*⊥)\s*\)*)*\s*\)*\s*\}",
    re.DOTALL,
)
MULTILINE_VACUOUS_EQ_RE = re.compile(r"=\s*\n\s*\(*\s*(?:⊤|¬\s*⊥)(?:\s*×\s*\(*\s*(?:⊤|¬\s*⊥)\s*\)*)*\s*\)*\s*(?:\n|$)")
SHADOW_UNPAREN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+([A-Z][A-Z0-9_]+)(?![A-Za-z0-9_.:])")
SHADOW_BIND_PAREN_RE = re.compile(
    r"(?:(?:\blet|\bif\s+let)\s+[^=\n]*|^\s*\|?\s*|=>\s*|\bmatch\b[^;\n]*)(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s*\(\s*([A-Z][A-Z0-9_]+)\s*\)"
)
PATTERN_TRAP_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+([0-9]+(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)|-[0-9]+)"
)
PATTERN_PATH_ARM_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+([A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)[^;\n]*↦"
)
PATTERN_QUOTED_TRAP_RE = re.compile(r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+(?:'[^'\n]*'|\"[^\"\n]*\")")
UNSAFE_BLOCK_RE = re.compile(r"(?<![A-Za-z0-9_])unsafe\s*\{")
EXTERN_ABI_RE = re.compile(r"(?<![A-Za-z0-9_])extern\s+\"")
OOM_ESCAPE_RE = re.compile(r"\b(?:from_elem\s*\([^)]*,\s*(?:!0(?:usize)?|usize::MAX)\s*\)|out_of_memory\s*\(\s*\))")
HASHMAP_FIXED_SEED_RE = re.compile(r"\b(?:HashMap|HashSet)\s*::\s*(?:<[^>;\n]*>\s*::\s*)?new\s*\(\s*\)")
FORBID_UNSAFE_RE = re.compile(r"#!?\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
CLAUSE_HEAD_RE = re.compile(
    r"\b(requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost)"
    r"(?:\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?))?\s*\{"
)
_NON_CLAUSE_PREFIX_RE = re.compile(r"(?:\b(?:if|while|match|return|let)\s*|(?:&&|\|\||!|=|\(|,|:)\s*)$")
_VACUOUS_TOP_ONLY_RE = re.compile(r"^\s*\(*\s*(?:⊤|¬\s*⊥)(?:\s*×\s*\(*\s*(?:⊤|¬\s*⊥)\s*\)*)*\s*\)*\s*$")
_VACUOUS_BOT_ONLY_RE = re.compile(r"^\s*\(*\s*(?:⊥|¬\s*⊤)(?:\s*×\s*\(*\s*(?:⊥|¬\s*⊤)\s*\)*)*\s*\)*\s*$")
FN_KEYWORD_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
SPACELESS_OP_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_]*\+[A-Za-z0-9_]+|[0-9]+\+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*∷\[)"
)
_OPAQUE_TYPE_NAMES = (
    r"Cell|RefCell|OnceCell|OnceLock|LazyCell|LazyLock|Mutex|RwLock|UnsafeCell|MaybeUninit|Weak|Waker|"
    r"Atomic(?:Bool|I8|I16|I32|I64|Isize|U8|U16|U32|U64|Usize|Ptr)"
)
OPAQUE_EQ_RE = re.compile(rf"\b(?:{_OPAQUE_TYPE_NAMES})\b[^;\n]*≡|≡[^;\n]*\b(?:{_OPAQUE_TYPE_NAMES})\b")
OPAQUE_TYPE_RE = re.compile(rf"\b(?:{_OPAQUE_TYPE_NAMES})\b")
CLOSURE_MACRO_CONTRACT_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*!\s*[\(\[\{][^\)\]\}]*\|[^|]*\|[^\)\]\}]*\b(?:spec|requires|ensures)\s*\{",
    re.DOTALL,
)
_GREEK_CONFUSABLES = "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧο"
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_IDENT_SCRIPT_RE = re.compile(r"\b[A-Za-z0-9_\u0370-\u03ff\u0400-\u04ff]+\b")
ANTT_HOLE_RE = re.compile(r"(?<![A-Za-z0-9_])\?(?![A-Za-z0-9_])")
ANTT_TAB_DASH_RE = re.compile(r"[\t\u00a0]--")
ATTR_BLOCK_RE = re.compile(r"#!?\s*\[([^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*)\]")
PROPHECY_NEW_RE = re.compile(r"\.new\b")
PROPHECY_SAFE_IMP_RE = re.compile(r"\.(?:old|post)\b[^;\n×]*(?:→|->)[^;\n×]*\.new\b")
CI_NEGATED_RE = re.compile(
    r"(?i)(?:\b(?:no|0|zero|without|none)\s+(?:confirmed\s+)?(?:critical|high)(?:-severity)?(?:\s*(?:or|/|and)\s*(?:critical|high)(?:-severity)?)?\b|\b(?:critical|high)(?:-severity)?\s*[:=]\s*(?:0|zero|none|no)\b)"
)
CI_POSITIVE_COUNT_RE = re.compile(
    r"(?i)(?:^|[\s(,\[])([1-9]\d*)\s+(?:confirmed\s+)?(?:critical|high)(?:-severity)?\b"
)
CI_HEADING_CAPS_RE = re.compile(r"^\s*(?:CRITICAL|HIGH)\s+")
CI_SEVERITY_HIT_RE = re.compile(
    r"(?i)(?:^\s*(?:critical|high)\b\s*[:\-\]]|\b(?:severity|risk|finding[^:=\n]*)\s*[:=]\s*(?:critical|high)\b|\[(?:critical|high)\]|\((?:critical|high)\)|\b(?:critical|high)\s*:|\s-\s*(?:critical|high)\b)"
)


def _read_bounded_audit_file(path: Path) -> str:
    if _is_symlink_or_junction(path):
        raise ValueError(f"scales audit: refusing symlink or junction input: {path}")
    with path.open("rb") as fh:
        raw = fh.read(MAX_AUDIT_FILE_BYTES + 1)
    if len(raw) > MAX_AUDIT_FILE_BYTES:
        raise ValueError(f"scales audit: input file exceeds {MAX_AUDIT_FILE_BYTES} bytes: {path}")
    return raw.decode("utf-8")


def _strip_rt_comments_keep_strings(text: str) -> str:
    """Strip // and nested /* ... */ comments while keeping string literals intact (for extern \"C\" checks)."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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
    """Extract (kind, qualifier, body, start_offset) for Rattle contract blocks with nested brace support."""
    out: list[tuple[str, str, str, int]] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = CLAUSE_HEAD_RE.search(text, pos)
        if not m:
            break
        kind = m.group(1)
        if kind in ("canceled", "ghost", "total_if", "panics_only_if") and _NON_CLAUSE_PREFIX_RE.search(
            text[max(0, m.start() - 24) : m.start()]
        ):
            pos = m.end()
            continue
        qual = re.sub(r"\s+", " ", (m.group(2) or "").strip())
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
    """Return (fn_name, params_text, header_start, next_fn_start) handling nested generics and Fn(...) -> T bounds."""
    n = len(text)
    parsed: list[tuple[str, str, int]] = []
    for m in FN_KEYWORD_RE.finditer(text):
        fn_name = m.group(1)
        pos = m.end()
        while pos < n and text[pos].isspace():
            pos += 1
        if pos < n and text[pos] == "<":
            gdepth = 1
            pos += 1
            while pos < n and gdepth > 0:
                if text[pos] == "-" and pos + 1 < n and text[pos + 1] == ">":
                    pos += 2
                    continue
                if text[pos] == "<":
                    gdepth += 1
                elif text[pos] == ">":
                    gdepth -= 1
                pos += 1
            while pos < n and text[pos].isspace():
                pos += 1
        if pos >= n or text[pos] != "(":
            continue
        paren_open = pos
        pdepth = 1
        k = paren_open + 1
        while k < n and pdepth > 0:
            if text[k] == "(":
                pdepth += 1
            elif text[k] == ")":
                pdepth -= 1
            k += 1
        params_text = text[paren_open + 1 : k - 1] if pdepth == 0 else ""
        parsed.append((fn_name, params_text, m.start()))
    spans: list[tuple[str, str, int, int]] = []
    for idx, (fn_name, params_text, start) in enumerate(parsed):
        end_pos = parsed[idx + 1][2] if idx + 1 < len(parsed) else n
        spans.append((fn_name, params_text, start, end_pos))
    return spans


def _extract_opaque_param_names(params_text: str) -> set[str]:
    """Split a function parameter list at top-level commas and extract params whose type mentions an opaque wrapper."""
    names: set[str] = set()
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in params_text:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur))
    for part in parts:
        if ":" not in part:
            continue
        lhs, rhs = part.split(":", 1)
        if not OPAQUE_TYPE_RE.search(rhs):
            continue
        m_name = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*$", lhs.strip())
        if m_name and m_name.group(1) not in ("mut", "ref"):
            names.add(m_name.group(1))
    return names


def _is_homoglyph_token(tok: str) -> bool:
    has_latin = bool(_LATIN_RE.search(tok))
    has_cyrillic = bool(_CYRILLIC_RE.search(tok))
    if has_cyrillic:
        return True
    return has_latin and any(ch in _GREEK_CONFUSABLES for ch in tok)


def _has_unsafe_prophecy_in_requires(body: str) -> bool:
    for conjunct in re.split(r"[×;\n]|&&", body):
        if not PROPHECY_NEW_RE.search(conjunct):
            continue
        if not PROPHECY_SAFE_IMP_RE.search(conjunct):
            return True
    return False


def scan_layer_a(spec_text: str, filename: str = "") -> list[str]:
    """Deterministic Layer A threat-model scan for vacuous contracts, binder traps, OOM/IO loopholes, and lexer cheats."""
    findings: list[str] = []
    is_antt = _looks_like_antt(spec_text, filename)
    cleaned_lines, lex_errs = _strip_comments_and_strings(spec_text, is_antt=is_antt)
    for err in lex_errs:
        findings.append(f"LEXER_SECURITY: {err}")

    raw_lines = [ln.rstrip("\r") for ln in spec_text.split("\n")]
    comment_only_lines = (
        [ln.rstrip("\r") for ln in _strip_rt_comments_keep_strings(spec_text).split("\n")]
        if not is_antt
        else []
    )
    for idx, code in enumerate(cleaned_lines, 1):
        code_no_antt_c = _strip_antt_comments(code)
        if (
            VACUOUS_EQ_RE.search(code_no_antt_c)
            or VACUOUS_BRACE_RE.search(code_no_antt_c)
            or VACUOUS_BOT_REQ_RE.search(code_no_antt_c)
        ):
            findings.append(f"VACUOUS_SPEC line {idx}: vacuous ⊤ postcondition or ⊥ precondition detected")
        for m in SHADOW_UNPAREN_RE.finditer(code):
            findings.append(f"PATTERN_SHADOW line {idx}: unqualified uppercase binding `{m.group(1)}`")
        for m in SHADOW_BIND_PAREN_RE.finditer(code):
            findings.append(f"PATTERN_SHADOW line {idx}: unqualified uppercase binding `{m.group(1)}`")
        for m in PATTERN_TRAP_RE.finditer(code):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: literal pattern `{m.group(1)}` binds instead of matching")
        for m in PATTERN_PATH_ARM_RE.finditer(code):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: Rust path `{m.group(1)}` in AnTT `↦` arm binds instead of matching")
        if PATTERN_QUOTED_TRAP_RE.search(raw_lines[idx - 1] if idx - 1 < len(raw_lines) else "") and re.search(
            r"(?<![A-Za-z0-9_])(?:Some|Ok|Err)\s+", code
        ):
            findings.append(f"PATTERN_BINDER_TRAP line {idx}: quoted char/string literal after Some/Ok/Err binds instead of matching")
        if not is_antt and (
            UNSAFE_BLOCK_RE.search(code)
            or (idx - 1 < len(comment_only_lines) and EXTERN_ABI_RE.search(comment_only_lines[idx - 1]))
        ):
            findings.append(f"UNSAFE_OR_EXTERN line {idx}: raw unsafe/extern block detected")
        if not is_antt:
            for attr_m in ATTR_BLOCK_RE.finditer(code):
                if _attr_enables_rust_dialect(attr_m.group(1)):
                    findings.append(f"AMBIENT_UNCONFINED line {idx}: dialect(Rust) makes unmarked functions unconfined by default")
                    break
        if not is_antt and OOM_ESCAPE_RE.search(code):
            findings.append(f"OOM_ESCAPE line {idx}: forced OOM/abort call bypasses postcondition verification")
        if not is_antt and HASHMAP_FIXED_SEED_RE.search(code):
            findings.append(
                f"HASHMAP_FIXED_SEED line {idx}: Rattle stdlib HashMap/HashSet::new() uses a fixed public seed (HashDoS hazard on untrusted keys)"
            )
        if not is_antt and FORBID_UNSAFE_RE.search(code):
            findings.append(
                f"FORBID_UNSAFE_STRIPPED line {idx}: Rattle's Rust dialect silently ignores #[forbid(unsafe_code)]"
            )
        if is_antt and OPAQUE_EQ_RE.search(code):
            findings.append(f"OPAQUE_EQUALITY line {idx}: propositional ≡ on interior-mutable/opaque type is vacuous")
        if is_antt and SPACELESS_OP_RE.search(code):
            findings.append(f"SPACELESS_CONTRACT_OP line {idx}: unspaced operator (`n+1`/`n+m` or `x∷[]`) parses as a single identifier")
        for m in _IDENT_SCRIPT_RE.finditer(code):
            if _is_homoglyph_token(m.group(0)):
                findings.append(f"MIXED_SCRIPT_HOMOGLYPH line {idx}: confusable Cyrillic/Greek homoglyph identifier `{m.group(0)}`")
        if is_antt and ANTT_HOLE_RE.search(code):
            findings.append(f"PROOF_HOLE_PRESENT line {idx}: unresolved AnTT `?` proof hole detected")
        if is_antt and ANTT_TAB_DASH_RE.search(raw_lines[idx - 1] if idx - 1 < len(raw_lines) else ""):
            findings.append(f"ANTT_TAB_DASH_TRAP line {idx}: tab/NBSP before `--` is parsed as code, not an AnTT comment")

    joined = "\n".join(cleaned_lines)
    joined_no_antt_c = _strip_antt_comments(joined)
    if (MULTILINE_VACUOUS_BLOCK_RE.search(joined_no_antt_c) or MULTILINE_VACUOUS_EQ_RE.search(joined_no_antt_c)) and not any(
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
                    return fn_name, _extract_opaque_param_names(params_text)
            return "", set()

        for kind, qual, body, start_off in _iter_balanced_clauses(joined):
            owner_name, owner_opaque = _owner_fn(start_off)
            if kind == "requires" and _has_unsafe_prophecy_in_requires(body):
                findings.append("PROPHECY_IN_PRECONDITION: `.new` borrow-end value inside `requires` makes contract vacuous")
            if "--" in body:
                findings.append("INLINE_CLAUSE_TRUNCATION: `--` inside Rattle contract block truncates remainder of clause")
            if SPACELESS_OP_RE.search(body):
                findings.append("SPACELESS_CONTRACT_OP: unspaced operator (`n+1`/`n+m` or `x∷[]`) in contract parses as a single identifier")
            if OPAQUE_EQ_RE.search(body):
                findings.append("OPAQUE_EQUALITY: propositional ≡ on interior-mutable/opaque type inside contract is vacuous")
            for pname in sorted(owner_opaque):
                if re.search(rf"\b{re.escape(pname)}(?:\.(?:old|new))?\s*≡|≡\s*{re.escape(pname)}\b", body):
                    findings.append(
                        f"OPAQUE_EQUALITY: propositional ≡ on opaque/interior-mutable binding `{pname}` is vacuous"
                    )
            if kind == "spec" and re.search(r"\brequires\b", body) and re.search(r"\bensures\b", body):
                findings.append("SILENT_TOTAL_DROP: `spec { ... requires ... ensures ... }` overrides crate-level `#![total]`/`#![never_panics]`")
            if kind == "requires" and _VACUOUS_BOT_ONLY_RE.match(_strip_antt_comments(body)):
                findings.append("VACUOUS_SPEC: `requires { ⊥ }` makes function precondition unsatisfiable")
            if kind == "total_if" and _VACUOUS_BOT_ONLY_RE.match(_strip_antt_comments(body)):
                findings.append("VACUOUS_SPEC: `total_if { ⊥ }` voids termination guarantee")
            if kind == "panics_only_if" and _VACUOUS_TOP_ONLY_RE.match(_strip_antt_comments(body)):
                findings.append("VACUOUS_SPEC: `panics_only_if { ⊤ }` allows unconditional panic")
            if kind == "ensures" and _VACUOUS_TOP_ONLY_RE.match(_strip_antt_comments(body)):
                findings.append("VACUOUS_SPEC: `ensures { ⊤ }` / `ensures { ¬ ⊥ }` postcondition is vacuous")
            if (qual == "io" or qual.startswith("io ")) and owner_name and owner_name != "main":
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

    proved_tags = run_proved_source_gate(spec_text.encode("utf-8", errors="surrogatepass"), is_antt=is_antt)
    if proved_tags:
        existing_blob = "\n".join(findings)
        for tag in proved_tags:
            if tag not in existing_blob:
                findings.append(f"{tag}: flagged by 0-axiom proved scales_cli source security gate")
    return findings


def _strip_md_clause_noise(clause: str) -> str:
    cleaned = clause.strip()
    cleaned = re.sub(r"^(?:[#>*-]+|\d+[.)])\s*", "", cleaned)
    cleaned = cleaned.replace("**", "").replace("__", "").replace("`", "")
    return cleaned.strip()


def verdict_has_high_or_critical(verdict_text: str | None) -> bool:
    """Return True on non-negated CRITICAL/HIGH severity findings across prose, Markdown, tables, or JSON."""
    if not verdict_text:
        return False
    stripped = verdict_text.strip()
    if stripped.startswith(("{", "[")):
        try:
            obj = json.loads(stripped)
            stack = [obj]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    sev = cur.get("severity")
                    if isinstance(sev, str) and sev.strip().upper() in ("CRITICAL", "HIGH"):
                        return True
                    stack.extend(cur.values())
                elif isinstance(cur, list):
                    stack.extend(cur)
        except json.JSONDecodeError:
            pass
    for raw_line in verdict_text.splitlines():
        # Split Markdown table cells and sentence/comma clauses so negation in one clause never masks a finding in another
        segments = [seg for cell in raw_line.split("|") for seg in re.split(r"(?<=[.!?])\s+|;\s+|,\s+", cell)]
        for seg in segments:
            clause = _strip_md_clause_noise(seg)
            if not clause:
                continue
            # Strip negated phrases rather than discarding the whole clause (so "[HIGH] bug, no critical issues" still triggers)
            clause = CI_NEGATED_RE.sub(" ", clause).strip()
            if not clause:
                continue
            if re.fullmatch(r"(?i)(?:critical|high)", clause):
                return True
            if CI_POSITIVE_COUNT_RE.search(clause) or CI_HEADING_CAPS_RE.search(clause) or CI_SEVERITY_HIT_RE.search(clause):
                return True
    return False


def _scan_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching close_ch for open_ch at open_idx, or -1."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def extract_uniqueness_obligations(spec_text: str, filename: str = "") -> list[dict[str, str]]:
    """Extract candidate AnTT uniqueness-witness obligations for functions with `ensures` clauses (TM-09)."""
    cleaned = _strip_rt_comments_keep_strings(spec_text)
    obligations: list[dict[str, str]] = []
    fn_head_re = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for m in fn_head_re.finditer(cleaned):
        fn_name = m.group(1)
        paren_open = m.end() - 1
        paren_close = _scan_balanced(cleaned, paren_open, "(", ")")
        if paren_close < 0:
            continue
        params = " ".join(cleaned[paren_open + 1 : paren_close].split())
        pos = paren_close + 1
        # Optional return type before first clause or function body `{`
        ret_ty = "()"
        rest = cleaned[pos:]
        ws_m = re.match(r"\s*", rest)
        pos += ws_m.end() if ws_m else 0
        if cleaned[pos : pos + 2] == "->":
            pos += 2
            # Scan return type up to first contract keyword or `{`
            ret_m = re.match(r"\s*(.*?)(?=\s*(?:\b(?:requires|ensures|panics_only_if|total_if|always|spec)\b|\{))", cleaned[pos:], re.DOTALL)
            if ret_m:
                ret_ty = " ".join(ret_m.group(1).split()) or "()"
                pos += ret_m.end()
        # Scan contract clauses before the function body `{` (stop at `{` or `;`)
        requires_body = ""
        ensures_body = ""
        ret_var = "result"
        while pos < len(cleaned):
            ws_m = re.match(r"\s*", cleaned[pos:])
            pos += ws_m.end() if ws_m else 0
            if pos >= len(cleaned) or cleaned[pos] in "{;":
                break
            cl_m = re.match(r"\b(requires|ensures|panics_only_if|total_if|always|spec)(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\s*\{", cleaned[pos:])
            if not cl_m:
                break
            kind = cl_m.group(1)
            binder = cl_m.group(2)
            brace_open = pos + cl_m.end() - 1
            brace_close = _scan_balanced(cleaned, brace_open, "{", "}")
            if brace_close < 0:
                break
            body = " ".join(cleaned[brace_open + 1 : brace_close].split())
            if kind == "requires":
                requires_body = body
            elif kind == "ensures":
                ensures_body = body
                if binder:
                    ret_var = binder
            pos = brace_close + 1
        if not ensures_body:
            continue
        line_no = spec_text.count("\n", 0, m.start()) + 1
        e1 = re.sub(rf"\b{re.escape(ret_var)}\b", "r1", ensures_body)
        e2 = re.sub(rf"\b{re.escape(ret_var)}\b", "r2", ensures_body)
        pre = f"({requires_body}) × " if requires_body else ""
        param_prefix = f"∀ ({params}). " if params else ""
        goal = f"{param_prefix}∃ r1 r2 : {ret_ty}. {pre}(r1 ≠ r2) × ({e1}) × ({e2})"
        obligations.append(
            {
                "function": fn_name,
                "file": filename,
                "line": str(line_no),
                "params": params,
                "return_type": ret_ty,
                "return_var": ret_var,
                "requires": requires_body,
                "witness_goal": goal,
            }
        )
    return obligations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scales audit")
    parser.add_argument("--profile", choices=["general", "defi"], default="general")
    parser.add_argument("--agent", action="store_true", help="Emit offline Cold-Audit Packet Markdown (compact for agents)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON for GitHub Code Scanning")
    parser.add_argument("--diff", type=Path, help="Optional path to Scales.lock contract diff file")
    parser.add_argument("--mutate", action="store_true", help="Run Layer B semantic mutation audit against --theorem-cmd")
    parser.add_argument(
        "--deep-mutate",
        "--whole-body",
        dest="deep_mutate",
        action="store_true",
        help="Include return-type-aware whole-body degenerate cheats + automatic stale proof pruning",
    )
    parser.add_argument(
        "--pr-table",
        action="store_true",
        help="Emit danger-tiered PR Markdown table for mutation results (escapes @ mentions)",
    )
    parser.add_argument("--theorem-cmd", default="", help="Prover command string for --mutate (e.g. 'rattle theorem ...')")
    parser.add_argument("--cache-target", default="build/audit.theorem.cache", help="Validated build/*.cache path to purge per mutant")
    parser.add_argument("--use-wsl", action="store_true", help="Force running --mutate theorem command inside WSL2")
    parser.add_argument("--distill-log", type=Path, help="Run Gate-D AnTT proof-error distiller on a raw log file")
    parser.add_argument("--exit-code", type=int, default=None, help="Optional prover process exit code for --distill-log")
    parser.add_argument("--archive-log", type=Path, default=Path("build/antt_raw.log"), help="Archive destination for --distill-log")
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root for Gate-D lemma auto-hints")
    parser.add_argument("--ci-endpoint", default="", help="Optional headless CI OpenAI-compatible URL")
    parser.add_argument("--model", default="gemma4-26b:latest")
    parser.add_argument("--uniqueness", action="store_true", help="Emit TM-09 AnTT uniqueness-witness obligations for functions with ensures clauses")
    parser.add_argument("--spec", type=Path, help="Path to .rt, .rs, or .antt file to audit")
    args = parser.parse_args(argv)
    if args.sarif and (args.ci_endpoint or args.pr_table or args.as_json or args.agent or args.uniqueness):
        print("scales audit: --sarif cannot be combined with --ci-endpoint, --pr-table, --json, --agent, or --uniqueness", file=sys.stderr)
        return 2
    if args.uniqueness and (args.ci_endpoint or args.pr_table or args.agent or args.mutate or args.deep_mutate):
        print("scales audit: --uniqueness cannot be combined with --ci-endpoint, --pr-table, --agent, --mutate, or --deep-mutate", file=sys.stderr)
        return 2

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
        try:
            report = distill_antt_log(raw_log, args.archive_log, workspace_dir=ws_dir, exit_code=args.exit_code)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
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

    if args.uniqueness:
        obligations = extract_uniqueness_obligations(spec_text, filename=str(args.spec))
        if args.as_json:
            print(json.dumps({"spec": str(args.spec), "uniqueness_obligations": obligations}, indent=2))
        elif not obligations:
            print(f"scales audit --uniqueness: no functions with ensures clauses found in {args.spec}")
        else:
            print(f"-- TM-09 AnTT Uniqueness-Witness Obligations for {args.spec}")
            print("-- If AnTT proves an existential below, the contract allows two distinct outputs for the same input.")
            for ob in obligations:
                print(f"-- {ob['function']} (line {ob['line']}): {ob['witness_goal']}")
        return 0

    layer_a_findings = scan_layer_a(spec_text, filename=str(args.spec))

    surviving_mutants: list[str] = []
    mutation_results = []
    mutation_failed_closed = False
    if args.mutate or args.deep_mutate:
        if not args.theorem_cmd.strip():
            print("scales audit: --mutate/--deep-mutate requires --theorem-cmd '<rattle theorem ...>'", file=sys.stderr)
            return 2
        try:
            results = run_mutation_audit(
                args.spec,
                shlex.split(args.theorem_cmd),
                args.cache_target,
                use_wsl=(True if args.use_wsl else None),
                workspace_root=args.workspace,
                include_whole_body=bool(args.deep_mutate),
            )
        except (ValueError, RuntimeError, OSError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        mutation_results = results
        killed_count = 0
        for r in results:
            if r.status == "KILLED":
                killed_count += 1
            elif r.status == "SURVIVED":
                pruned_tag = " [PRUNED_OLD_PROOFS]" if r.pruned_old_proofs else ""
                surviving_mutants.append(
                    f"[{r.tier}] {r.mutant_id} {r.fn_name or '<module>'} {r.rule} line {r.line_no} (exit={r.exit_code}){pruned_tag}"
                )
            elif r.status == "BASELINE_FAILED":
                mutation_failed_closed = True
                surviving_mutants.append(f"BASELINE_FAILED (unmutated --theorem-cmd exited {r.exit_code})")
            else:
                surviving_mutants.append(
                    f"{r.status}: [{r.tier}] {r.mutant_id} {r.rule} line {r.line_no} (exit={r.exit_code})"
                )
        if results and killed_count == 0:
            mutation_failed_closed = True

    packet = build_cold_audit_packet(
        spec_text,
        profile=args.profile,
        contract_diff=diff_text,
        layer_a_findings=layer_a_findings,
        surviving_mutants=surviving_mutants,
    )
    if args.agent:
        packet["agent_compact"] = True
    if args.ci_endpoint:
        try:
            verdict_text = run_ci_endpoint_audit(packet, ci_endpoint=args.ci_endpoint, model=args.model)
        except (ValueError, TypeError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(verdict_text)
        return (
            1
            if (verdict_has_high_or_critical(verdict_text) or layer_a_findings or surviving_mutants or mutation_failed_closed)
            else 0
        )

    if args.pr_table and mutation_results:
        print(format_mutation_pr_table(mutation_results, layer_a_findings=layer_a_findings))
    elif args.sarif:
        print(json.dumps(format_sarif_report(packet, str(args.spec)), indent=2))
    elif args.as_json:
        print(json.dumps(packet, indent=2))
    else:
        print(format_cold_audit_markdown(packet))
    if surviving_mutants or layer_a_findings or mutation_failed_closed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
