"""Deterministic workspace intelligence for Scales v0.2: lemmas, impact DAG, toolchain pins, and unconfined surface."""

from __future__ import annotations

import hashlib
import os
import re
import tomllib
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

from runner.os_layer import (
    APP_NAME,
    SAFE_CRATE_RE,
    _is_symlink_or_junction,
    audit_remote_manifest_isolation,
    export_receipt_path,
    is_pinned_sha40,
    parse_git_ls_tree_z,
    validate_git_url,
    walk_workspace_files,
)

SCAN_SKIP_DIRS = frozenset(
    {".git", "target", "build", ".scales_cache", "node_modules", "__pycache__", ".venv", "venv"}
)

MAX_INTEL_FILE_BYTES = 2 * 1024 * 1024
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")

# AnTT public lemma / abbrev / data / record / instance / unfoldable / axiom / pattern headers
ANTT_PUB_DECL_RE = re.compile(
    r"^(?:(abbrev|data|record|instance|unfoldable|pattern|axiom)\s+pub|"
    r"pub(?:\s+(abbrev|data|record|instance|unfoldable|pattern|axiom))?)\s+"
    r"([A-Za-z_][A-Za-z0-9_?'\-]*)(?=$|\s|:|\(|\[|\{)(.*)$"
)
ANTT_MOD_WHERE_RE = re.compile(r"^(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z0-9_.\-]*)\s+where\b")
ANTT_CTOR_OR_FIELD_RE = re.compile(r"^(?:\|\s*)?([A-Za-z_][A-Za-z0-9_?'\-]*)\s*:(.*)$")
ANTT_IGNORE_FIRST = frozenset({"from", "mod", "use", "where", "open"})
ANTT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_?'\-]*")
SIG_ATOM_RE = re.compile(r"->|→|≡|≤|≥|≠|×|ℕ|∷|\^|\+|-|\*|/|<|>|=|\(|\)|\[|\]|_|\b[A-Za-z_][A-Za-z0-9_?'\-]*\b|[0-9]+")
NARROW_INT_TYPE_RE = re.compile(r"\b(?:u8|u16|i8|i16)\b")
VERDICT_AXIOM_HDR_RE = re.compile(r"^axiom\s+([^\s,]+)")
AXIOM_FORGERY_CHARS = frozenset(
    {
        "\u000b",
        "\u000c",
        "\u0085",
        "\u00a0",
        "\u00ad",
        "\u034f",
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u2028",
        "\u2029",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u3164",
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),
        "\ufeff",
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),
    }
)
ANTT_NOISE_TOKENS = frozenset(
    {
        "goal",
        "line",
        "known",
        "args",
        "loop",
        "now",
        "old",
        "new",
        "result",
        "invariant",
        "preserved",
        "init",
        "measure",
        "returns",
        "clause",
        "ok",
        "err",
        "error",
        "proof",
        "obligation",
        "failed",
        "does",
        "not",
        "follow",
        "counterexample",
        "omega",
        "grind_qf",
        "type",
        "some",
        "none",
        "list",
        "bool",
        "option",
        "true",
        "false",
        "the",
        "and",
        "with",
        "from",
        "use",
    }
)
ANTT_OBLIGATION_SUFFIXES = (
    "-returns",
    "-preserved",
    "-init",
    "-measure",
    "-clause-ok",
    "-goal",
)

UNCONFINED_EXACT_RE = re.compile(r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?unconfined$")
CFG_ATTR_UNCONFINED_RE = re.compile(
    r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?cfg_attr\s*\(.*\b(?:r#)?unconfined\b.*\)$", re.DOTALL
)
RUST_DIALECT_ATTR_RE = re.compile(
    r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?dialect\s*\(\s*(?:r#)?Rust\s*\)$"
)
CFG_ATTR_RUST_DIALECT_RE = re.compile(
    r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?cfg_attr\s*\(.*\b(?:r#)?dialect\s*\(\s*(?:r#)?Rust\s*\).*\)$",
    re.DOTALL,
)
PATH_ATTR_RE = re.compile(r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?path\s*=")
CFG_ATTR_PATH_RE = re.compile(
    r"^(?:::)?(?:(?:r#)?[^\W\d]\w*::)*(?:r#)?cfg_attr\s*\(.*\b(?:r#)?path\s*=.*\)$", re.DOTALL
)
INCLUDE_MACRO_RE = re.compile(r"\b(?:r#)?(include|include_str|include_bytes)\s*!")
USE_INCLUDE_ALIAS_RE = re.compile(r"\buse\b[^;]*::[^;]*\b(?:r#)?(include|include_str|include_bytes)\b")
RAW_IDENT_RE = re.compile(r"r#[^\W\d]\w*|[^\W\d]\w*")
FN_MODIFIERS = frozenset({"pub", "default", "const", "async", "unsafe", "extern"})

# Rust Reference UAX #31 Pattern_White_Space (exact 11 code points)
RUST_PATTERN_WHITESPACE = frozenset(
    {"\u0009", "\u000a", "\u000b", "\u000c", "\u000d", "\u0020", "\u0085", "\u200e", "\u200f", "\u2028", "\u2029"}
)
INVISIBLE_PATTERN_WS = frozenset({"\u200e", "\u200f"})
BIDI_TROJAN_CONTROLS = frozenset(
    {
        "\u061c",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
SUSPICIOUS_UNICODE_CONTROLS = BIDI_TROJAN_CONTROLS | frozenset(
    {
        "\u00a0",
        "\u034f",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u2060",
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\u3164",
        "\ufeff",
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),
    }
)


@dataclass(frozen=True)
class LemmaEntry:
    name: str
    kind: str
    file: str
    line: int
    signature: str

    def format_compact(self) -> str:
        return f"{self.name} ({self.file}:{self.line}): {self.signature}"


@dataclass
class ImpactReport:
    target: str
    target_dir: str
    direct_dependents: list[str] = field(default_factory=list)
    transitive_dependents: list[str] = field(default_factory=list)
    affected_proof_files: list[str] = field(default_factory=list)
    affected_contract_files: list[str] = field(default_factory=list)
    unconfined_surface: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def format_text(self) -> str:
        lines = [
            f"[IMPACT] crate={self.target} dir={self.target_dir}",
            f"  direct_dependents ({len(self.direct_dependents)}): {', '.join(self.direct_dependents) or 'none'}",
            f"  transitive_dependents ({len(self.transitive_dependents)}): {', '.join(self.transitive_dependents) or 'none'}",
            f"  affected_proof_files ({len(self.affected_proof_files)}):",
        ]
        for p in self.affected_proof_files:
            lines.append(f"    - {p}")
        lines.append(f"  affected_contract_files ({len(self.affected_contract_files)}):")
        for c in self.affected_contract_files:
            lines.append(f"    - {c}")
        if self.unconfined_surface:
            lines.append("  unconfined_surface:")
            for cname in sorted(self.unconfined_surface):
                fns = self.unconfined_surface[cname]
                label = ", ".join(fns) if fns else "PURE (0 unconfined)"
                lines.append(f"    - {cname}: {label}")
        return "\n".join(lines)


def _read_bounded_text(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing symlink input: {path}")
    if not path.is_file():
        raise ValueError(f"{APP_NAME}: refusing non-regular file: {path}")
    size = path.stat().st_size
    if size > MAX_INTEL_FILE_BYTES:
        raise ValueError(f"{APP_NAME}: file exceeds {MAX_INTEL_FILE_BYTES} bytes: {path}")
    return path.read_text(encoding="utf-8")


def _resolve_relative_no_symlink(
    base_dir: Path,
    rel_path: str,
    allow_parent_escape: bool = True,
) -> Path | None:
    """Resolve a relative path from base_dir while rejecting absolute paths, NULs, symlinks/junctions, and optional parent escapes."""
    if not rel_path or "\x00" in rel_path:
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return None
    cur = base_dir
    if _is_symlink_or_junction(cur):
        return None
    for part in norm.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if not allow_parent_escape:
                return None
            cur = cur.parent
            if _is_symlink_or_junction(cur):
                return None
        else:
            cur = cur / part
            if _is_symlink_or_junction(cur):
                return None
    if not allow_parent_escape:
        try:
            cur.resolve().relative_to(base_dir.resolve())
        except (OSError, ValueError):
            return None
    return cur


def _split_sig_atoms(text: str) -> list[str]:
    norm = text.replace("->", "→")
    return [tok.lower() for tok in SIG_ATOM_RE.findall(norm)]


def _extract_conclusion_atoms(sig: str) -> list[str]:
    norm = sig.replace("->", "→")
    if "→" in norm:
        tail = norm.rsplit("→", 1)[1]
    elif ":" in norm:
        tail = norm.split(":", 1)[1]
    else:
        tail = norm
    return _split_sig_atoms(tail)


def _wildcard_pattern_score(query_atoms: list[str], sig_atoms: list[str], concl_atoms: list[str]) -> int:
    """Ordered subsequence matcher supporting `_` wildcards with contiguous-run and conclusion-head bonuses."""
    if not query_atoms or not sig_atoms:
        return 0
    qi = 0
    matched_positions: list[int] = []
    for si, stok in enumerate(sig_atoms):
        if qi >= len(query_atoms):
            break
        qtok = query_atoms[qi]
        if qtok == "_" or stok == qtok:
            matched_positions.append(si)
            qi += 1
    if qi < len(query_atoms):
        return 0
    score = 20
    # Reward contiguous literal matches
    for idx in range(1, len(matched_positions)):
        if matched_positions[idx] == matched_positions[idx - 1] + 1:
            score += 12
    # Reward matches concentrated inside the conclusion after final arrow
    lit_q = [t for t in query_atoms if t != "_"]
    if lit_q and concl_atoms:
        concl_set = set(concl_atoms)
        hits_in_concl = sum(1 for t in lit_q if t in concl_set)
        score += int(20 * hits_in_concl / max(len(concl_atoms), 1))
        if lit_q[0] == concl_atoms[0]:
            score += 15
    return score


def index_workspace_lemmas(workspace_dir: Path) -> list[LemmaEntry]:
    """Deterministically index public lemmas, abbrevs, data/record constructors/fields, and mod .. where blocks."""
    if not workspace_dir.is_dir():
        return []
    entries: list[LemmaEntry] = []
    for rel, path in walk_workspace_files(workspace_dir):
        if path.suffix != ".antt":
            continue
        try:
            text = _read_bounded_text(path)
        except (OSError, ValueError):
            continue
        lines = [ln.rstrip("\r") for ln in text.split("\n")]
        mod_stack: list[tuple[int, str]] = []
        active_type_block: tuple[int, str, str] | None = None
        i = 0
        while i < len(lines):
            raw = lines[i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("--"):
                i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            while mod_stack and indent <= mod_stack[-1][0]:
                mod_stack.pop()
            if active_type_block is not None and indent <= active_type_block[0]:
                active_type_block = None

            m_mod = ANTT_MOD_WHERE_RE.match(stripped)
            if m_mod:
                mod_stack.append((indent, m_mod.group(1).strip()))
                active_type_block = None
                i += 1
                continue

            # Inside a `data`/`record` declaration block, index constructors or fields
            if active_type_block is not None and indent > active_type_block[0]:
                m_cf = ANTT_CTOR_OR_FIELD_RE.match(stripped)
                if m_cf:
                    cf_name = m_cf.group(1).strip()
                    cf_rest = m_cf.group(2).split("--", 1)[0].strip()
                    parent_kind, parent_name = active_type_block[1], active_type_block[2]
                    qual = f"{parent_name}.{cf_name}"
                    sig = re.sub(r"\s+", " ", f"{qual} : {cf_rest}").strip()
                    if len(sig) > 200:
                        sig = sig[:197] + "..."
                    entries.append(
                        LemmaEntry(
                            name=qual,
                            kind="ctor" if parent_kind == "data" else "field",
                            file=rel,
                            line=i + 1,
                            signature=sig,
                        )
                    )
                i += 1
                continue

            # Only parse declarations at current module indentation level
            expected_min = (mod_stack[-1][0] + 1) if mod_stack else 0
            if (not mod_stack and indent > 0) or (mod_stack and indent < expected_min):
                i += 1
                continue

            m = ANTT_PUB_DECL_RE.match(stripped)
            if not m:
                i += 1
                continue
            kind = (m.group(1) or m.group(2) or "lemma").strip()
            bare_name = m.group(3).strip()
            if bare_name in ANTT_IGNORE_FIRST:
                i += 1
                continue
            prefix = ".".join(mod_name for _, mod_name in mod_stack)
            full_name = f"{prefix}.{bare_name}" if prefix else bare_name
            rest = m.group(4).split("--", 1)[0].strip()
            sig_parts = [f"{full_name} {rest}".strip()] if rest else [full_name]
            if kind in ("data", "record"):
                active_type_block = (indent, kind, full_name)
                sig = re.sub(r"\s+", " ", " ".join(sig_parts)).strip()
                if len(sig) > 200:
                    sig = sig[:197] + "..."
                entries.append(LemmaEntry(name=full_name, kind=kind, file=rel, line=i + 1, signature=sig))
                i += 1
                continue
            j = i + 1
            while j < len(lines) and len(" ".join(sig_parts)) < 220:
                nxt = lines[j]
                nxt_strip = nxt.strip()
                if not nxt_strip or nxt_strip.startswith("--"):
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= indent:
                    break
                clean_nxt = nxt_strip.split("--", 1)[0].strip()
                if clean_nxt.startswith(("|", "=")):
                    break
                sig_parts.append(clean_nxt)
                j += 1
            sig = re.sub(r"\s+", " ", " ".join(sig_parts)).strip()
            if len(sig) > 200:
                sig = sig[:197] + "..."
            entries.append(LemmaEntry(name=full_name, kind=kind, file=rel, line=i + 1, signature=sig))
            i = j
    entries.sort(key=lambda e: (e.name, e.file, e.line))
    return entries


def search_lemmas(workspace_dir: Path, query: str, limit: int = 10) -> list[LemmaEntry]:
    """Search indexed workspace lemmas by name, segment, or `_`-wildcard type signature pattern."""
    q = query.strip()
    if not q:
        return index_workspace_lemmas(workspace_dir)[:limit]
    ql = q.lower()
    q_norm = ql.replace("-", "_")
    q_atoms = _split_sig_atoms(q)
    is_type_pattern = ("_" in q_atoms) or any(op in q for op in ("→", "->", "≡", "=", "+", "≤", "<", "×"))
    ranked: list[tuple[int, int, str, str, int, LemmaEntry]] = []
    for entry in index_workspace_lemmas(workspace_dir):
        nl = entry.name.lower()
        nl_bare = nl.rsplit(".", 1)[-1]
        nl_norm = nl_bare.replace("-", "_")
        sl = entry.signature.lower()
        if nl == ql or nl_bare == ql:
            tier, bonus = 0, 100
        elif nl_bare.startswith(ql) or nl.startswith(ql):
            tier, bonus = 1, 80
        elif q_norm in nl_norm.split("_"):
            tier, bonus = 1, 70
        elif ql in nl:
            tier, bonus = 2, 50
        elif is_type_pattern:
            sig_atoms = _split_sig_atoms(entry.signature)
            concl_atoms = _extract_conclusion_atoms(entry.signature)
            wscore = _wildcard_pattern_score(q_atoms, sig_atoms, concl_atoms)
            if wscore <= 0:
                continue
            tier, bonus = 2, wscore
        elif ql in sl:
            tier, bonus = 3, 20
        else:
            continue
        ranked.append((tier, -bonus, entry.name, entry.file, entry.line, entry))
    ranked.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))
    return [item[5] for item in ranked[:limit]]


def find_lemma_hints_for_log(
    workspace_dir: Path,
    open_goals: list[str],
    missing_facts: list[str],
    errors: list[str],
    limit: int = 5,
) -> list[str]:
    """Match failing AnTT goals/errors against reusable workspace lemmas and return compact Gate-D hints."""
    entries = index_workspace_lemmas(workspace_dir)
    if not entries:
        return []
    blob = "\n".join(open_goals + missing_facts + errors)
    raw_tokens = ANTT_TOKEN_RE.findall(blob)
    tokens: list[str] = []
    seen_tok: set[str] = set()
    for tok in raw_tokens:
        tl = tok.lower()
        if any(tl.endswith(sfx) for sfx in ANTT_OBLIGATION_SUFFIXES) or "-loop-" in tl or tl.startswith("loop-"):
            continue
        candidates = [tl]
        if tl.endswith("?") and len(tl) > 3:
            candidates.append(tl[:-1])
        for cand in candidates:
            if len(cand) < 3 or cand in ANTT_NOISE_TOKENS or cand in seen_tok:
                continue
            seen_tok.add(cand)
            tokens.append(cand)
    if not tokens:
        return []
    scored: list[tuple[int, int, str, str, int, LemmaEntry]] = []
    for entry in entries:
        nl = entry.name.lower()
        if any(nl.endswith(sfx) for sfx in ANTT_OBLIGATION_SUFFIXES):
            continue
        sl = entry.signature.lower()
        score = 0
        for tok in tokens:
            if tok == nl:
                score += 8
            elif nl.startswith(tok):
                score += 5
            elif tok in nl:
                score += 3
            elif tok in sl:
                score += 1
        if score > 0:
            scored.append((-score, len(entry.signature), entry.name, entry.file, entry.line, entry))
    scored.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))
    return [item[5].format_compact() for item in scored[:limit]]


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _strip_and_inspect_rt_source(text: str, source_label: str = "<source>") -> tuple[str, list[str]]:
    """Single-pass Rust/Rattle lexer handling comments, lifetimes, raw/byte/c strings, escaped chars, and Unicode controls.

    Returns (stripped_code, security_errors). Trojan-Source bidi overrides (CVE-2021-42574) are
    rejected anywhere in the source (including comments and string literals), and invisible Rust
    Pattern_White_Space (U+200E/U+200F) / zero-width controls outside comments/strings are flagged.
    """
    out: list[str] = []
    errors: list[str] = []
    seen_unicode_errs: set[str] = set()
    # Trojan-Source bidi overrides are valid inside Rust comments/strings; reject everywhere
    for ch_scan in text:
        if ch_scan in BIDI_TROJAN_CONTROLS:
            code_pt = f"U+{ord(ch_scan):04X}"
            if code_pt not in seen_unicode_errs:
                seen_unicode_errs.add(code_pt)
                errors.append(
                    f"{APP_NAME}: Trojan-Source bidi Unicode control {code_pt} detected in {source_label}"
                )
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Nested block comment /* ... */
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
        # Char literal ('a', '\'', '\x7f', '\u{...}') OR Rust lifetime ('r, 'a, 'static, 'r#ident)
        # MUST run before raw-string detection so `'r"\""` never misparses `r"` as a raw string.
        if ch == "'" or (
            ch == "b" and i + 1 < n and text[i + 1] == "'" and (i == 0 or not _is_ident_char(text[i - 1]))
        ):
            quote_pos = i + 1 if ch == "b" else i
            if (
                quote_pos + 2 < n
                and text[quote_pos + 1] != "\\"
                and text[quote_pos + 1] != "'"
                and text[quote_pos + 1] != "\n"
                and text[quote_pos + 2] == "'"
            ):
                out.append(" " * (quote_pos + 3 - i))
                i = quote_pos + 3
                continue
            if quote_pos + 2 < n and text[quote_pos + 1] == "\\":
                esc_ch = text[quote_pos + 2]
                # 1-char escapes including `\'`, `\"`, `\\`, `\n`, `\r`, `\t`, `\0`
                if quote_pos + 3 < n and text[quote_pos + 3] == "'":
                    out.append(" " * (quote_pos + 4 - i))
                    i = quote_pos + 4
                    continue
                # Hex escape `\xHH`
                if esc_ch == "x" and quote_pos + 5 < n and text[quote_pos + 5] == "'":
                    out.append(" " * (quote_pos + 6 - i))
                    i = quote_pos + 6
                    continue
                # Unicode escape `\u{...}` (arbitrary underscores allowed by Rust)
                if esc_ch == "u" and quote_pos + 3 < n and text[quote_pos + 3] == "{":
                    k = quote_pos + 4
                    while k < n and text[k] in "0123456789abcdefABCDEF_":
                        k += 1
                    if k + 1 < n and text[k] == "}" and text[k + 1] == "'":
                        out.append(" " * (k + 2 - i))
                        i = k + 2
                        continue
            # Lifetime token ('ident, '_, 'r#ident) when ch == "'"
            if ch == "'" and i + 1 < n:
                if text[i + 1 : i + 3] == "r#" and i + 3 < n and (text[i + 3].isalpha() or text[i + 3] == "_"):
                    k = i + 3
                    while k < n and _is_ident_char(text[k]):
                        k += 1
                    out.append(text[i:k])
                    i = k
                    continue
                if text[i + 1].isalpha() or text[i + 1] == "_":
                    k = i + 2
                    while k < n and _is_ident_char(text[k]):
                        k += 1
                    out.append(text[i:k])
                    i = k
                    continue
        # Raw string r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r" and (i == 0 or not _is_ident_char(text[i - 1])):
            raw_prefix_len = 1
        elif ch in ("b", "c") and i + 1 < n and text[i + 1] == "r" and (i == 0 or not _is_ident_char(text[i - 1])):
            raw_prefix_len = 2
        if raw_prefix_len:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                out.append(" " * (j - i + 1))
                i = j + 1
                close_seq = '"' + ("#" * hashes)
                end_pos = text.find(close_seq, i)
                if end_pos == -1:
                    for c in text[i:]:
                        out.append("\n" if c == "\n" else " ")
                    i = n
                else:
                    for c in text[i : end_pos + len(close_seq)]:
                        out.append("\n" if c == "\n" else " ")
                    i = end_pos + len(close_seq)
                continue
        # Normal / byte / c-string literal "...", b"...", c"..."
        if ch == '"' or (
            ch in ("b", "c") and i + 1 < n and text[i + 1] == '"' and (i == 0 or not _is_ident_char(text[i - 1]))
        ):
            if ch != '"':
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == '"':
                    break
            continue
        # Rust Pattern_White_Space + invisible/bidi Unicode hardening outside comments/strings
        if ch in INVISIBLE_PATTERN_WS:
            code_pt = f"U+{ord(ch):04X}"
            if code_pt not in seen_unicode_errs:
                seen_unicode_errs.add(code_pt)
                errors.append(
                    f"{APP_NAME}: invisible Rust Pattern_White_Space character {code_pt} outside comment/string in {source_label}"
                )
            out.append(" ")
            i += 1
            continue
        if ch in SUSPICIOUS_UNICODE_CONTROLS and not (ch == "\ufeff" and i == 0):
            code_pt = f"U+{ord(ch):04X}"
            if code_pt not in seen_unicode_errs:
                seen_unicode_errs.add(code_pt)
                errors.append(
                    f"{APP_NAME}: suspicious invisible/bidi Unicode control {code_pt} outside comment/string in {source_label}"
                )
            out.append(" ")
            i += 1
            continue
        if ch in RUST_PATTERN_WHITESPACE:
            out.append("\n" if ch in ("\n", "\u2028", "\u2029") else " ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), errors


def _strip_rt_comments_and_strings(text: str) -> str:
    """Single-pass Rust/Rattle lexer replacing //, nested /*...*/, strings, raw strings, and char literals with spaces."""
    cleaned, _ = _strip_and_inspect_rt_source(text)
    return cleaned


def _strip_rt_comments_preserve_strings(text: str) -> str:
    """Strip `//` and nested `/* ... */` comments while preserving string, byte, raw-string, and char literals verbatim."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Nested block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r" and (i == 0 or not _is_ident_char(text[i - 1])):
            raw_prefix_len = 1
        elif ch in ("b", "c") and i + 1 < n and text[i + 1] == "r" and (i == 0 or not _is_ident_char(text[i - 1])):
            raw_prefix_len = 2
        if raw_prefix_len:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                close_seq = '"' + ("#" * hashes)
                end_pos = text.find(close_seq, j + 1)
                if end_pos == -1:
                    out.append(text[i:])
                    i = n
                else:
                    out.append(text[i : end_pos + len(close_seq)])
                    i = end_pos + len(close_seq)
                continue
        # Normal / byte / c-string literal "...", b"...", c"..."
        if ch == '"' or (
            ch in ("b", "c") and i + 1 < n and text[i + 1] == '"' and (i == 0 or not _is_ident_char(text[i - 1]))
        ):
            start = i
            if ch != '"':
                i += 1
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                c = text[i]
                i += 1
                if c == '"':
                    break
            out.append(text[start:i])
            continue
        # Char / byte-char literal `'a'`, `'\''`, `b'/'`
        if ch == "'" or (
            ch == "b" and i + 1 < n and text[i + 1] == "'" and (i == 0 or not _is_ident_char(text[i - 1]))
        ):
            quote_pos = i + 1 if ch == "b" else i
            if (
                quote_pos + 2 < n
                and text[quote_pos + 1] != "\\"
                and text[quote_pos + 1] != "'"
                and text[quote_pos + 1] != "\n"
                and text[quote_pos + 2] == "'"
            ):
                out.append(text[i : quote_pos + 3])
                i = quote_pos + 3
                continue
            if quote_pos + 2 < n and text[quote_pos + 1] == "\\":
                esc_ch = text[quote_pos + 2]
                if quote_pos + 3 < n and text[quote_pos + 3] == "'":
                    out.append(text[i : quote_pos + 4])
                    i = quote_pos + 4
                    continue
                if esc_ch == "x" and quote_pos + 5 < n and text[quote_pos + 5] == "'":
                    out.append(text[i : quote_pos + 6])
                    i = quote_pos + 6
                    continue
                if esc_ch == "u" and quote_pos + 3 < n and text[quote_pos + 3] == "{":
                    k = quote_pos + 4
                    while k < n and text[k] in "0123456789abcdefABCDEF_":
                        k += 1
                    if k + 1 < n and text[k] == "}" and text[k + 1] == "'":
                        out.append(text[i : k + 2])
                        i = k + 2
                        continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_attr_inner(inner: str) -> str:
    compact = re.sub(r"\s+", " ", inner).strip()
    return re.sub(r"\s*::\s*", "::", compact)


def _attr_marks_unconfined(inner: str) -> bool:
    compact = _normalize_attr_inner(inner)
    if UNCONFINED_EXACT_RE.match(compact):
        return True
    return bool(CFG_ATTR_UNCONFINED_RE.match(compact))


def _attr_marks_path_directive(inner: str) -> bool:
    compact = _normalize_attr_inner(inner)
    return bool(PATH_ATTR_RE.match(compact) or CFG_ATTR_PATH_RE.match(compact))


def _attr_enables_rust_dialect(inner: str) -> bool:
    compact = _normalize_attr_inner(inner)
    return bool(RUST_DIALECT_ATTR_RE.match(compact) or CFG_ATTR_RUST_DIALECT_RE.match(compact))


UNCONFINED_RS_ROOT_SENTINEL = "<crate-root:.rs>"


def _scan_stripped_unconfined_and_directives(
    cleaned: str,
    source_label: str = "<source>",
    *,
    is_crate_root: bool = True,
) -> tuple[set[str], list[str]]:
    """Token-stream parser finding #[unconfined] functions and rejecting #[path = ...], include!, #![unconfined], #![dialect(Rust)], and macro-generated unconfined fns."""
    found: set[str] = set()
    errors: list[str] = []
    n = len(cleaned)
    i = 0
    pending_unconfined = False
    flagged_path = False
    flagged_rust_dialect = False
    flagged_inner_unconfined = False

    def _skip_ws(pos: int) -> int:
        while pos < n and (cleaned[pos].isspace() or cleaned[pos] in RUST_PATTERN_WHITESPACE):
            pos += 1
        return pos

    def _skip_balanced(pos: int, open_ch: str, close_ch: str) -> int:
        depth = 1
        pos += 1
        while pos < n and depth > 0:
            if cleaned[pos] == open_ch:
                depth += 1
            elif cleaned[pos] == close_ch:
                depth -= 1
            pos += 1
        return pos

    while i < n:
        i = _skip_ws(i)
        if i >= n:
            break
        # Inner attribute #![ ... ] or outer attribute #[ ... ]
        if cleaned[i] == "#":
            j = _skip_ws(i + 1)
            if j < n and cleaned[j] == "!":
                k = _skip_ws(j + 1)
                if k < n and cleaned[k] == "[":
                    end = _skip_balanced(k, "[", "]")
                    inner = cleaned[k + 1 : end - 1]
                    if _attr_marks_unconfined(inner) and not flagged_inner_unconfined:
                        flagged_inner_unconfined = True
                        errors.append(
                            f"{APP_NAME}: disallowed inner #![unconfined] attribute (untrackable scope-wide I/O) in {source_label}"
                        )
                    if _attr_marks_path_directive(inner) and not flagged_path:
                        flagged_path = True
                        errors.append(
                            f"{APP_NAME}: disallowed #[path = ...] external module directive in {source_label}"
                        )
                    if is_crate_root and _attr_enables_rust_dialect(inner) and not flagged_rust_dialect:
                        flagged_rust_dialect = True
                        errors.append(
                            f"{APP_NAME}: disallowed dialect(Rust) attribute (makes all functions unconfined by default) in {source_label}"
                        )
                    i = end
                    continue
            if j < n and cleaned[j] == "[":
                end = _skip_balanced(j, "[", "]")
                inner = cleaned[j + 1 : end - 1]
                if _attr_marks_unconfined(inner):
                    pending_unconfined = True
                if _attr_marks_path_directive(inner) and not flagged_path:
                    flagged_path = True
                    errors.append(
                        f"{APP_NAME}: disallowed #[path = ...] external module directive in {source_label}"
                    )
                if is_crate_root and _attr_enables_rust_dialect(inner) and not flagged_rust_dialect:
                    flagged_rust_dialect = True
                    errors.append(
                        f"{APP_NAME}: disallowed dialect(Rust) attribute (makes all functions unconfined by default) in {source_label}"
                    )
                i = end
                continue
            pending_unconfined = False
            i += 1
            continue

        if pending_unconfined:
            m_id = RAW_IDENT_RE.match(cleaned, i)
            if m_id:
                tok = m_id.group(0)
                if tok == "fn":
                    j = _skip_ws(m_id.end())
                    if j < n and cleaned[j] == "$":
                        errors.append(
                            f"{APP_NAME}: disallowed macro-generated #[unconfined] function declaration in {source_label}"
                        )
                        i = j + 1
                    else:
                        m_name = RAW_IDENT_RE.match(cleaned, j)
                        if m_name:
                            raw_name = m_name.group(0)
                            found.add(raw_name.removeprefix("r#"))
                            i = m_name.end()
                        else:
                            i = j
                    pending_unconfined = False
                    continue
                if tok in FN_MODIFIERS:
                    i = m_id.end()
                    if tok == "pub":
                        j = _skip_ws(i)
                        if j < n and cleaned[j] == "(":
                            i = _skip_balanced(j, "(", ")")
                    continue
            pending_unconfined = False

        # Advance past identifier (including r#ident) or single punctuation char
        m_id = RAW_IDENT_RE.match(cleaned, i)
        if m_id:
            i = m_id.end()
        else:
            i += 1

    m_inc = INCLUDE_MACRO_RE.search(cleaned)
    if m_inc:
        errors.append(
            f"{APP_NAME}: disallowed compile-time file-inclusion macro {m_inc.group(1)}! in {source_label}"
        )
    m_alias = USE_INCLUDE_ALIAS_RE.search(cleaned)
    if m_alias:
        errors.append(
            f"{APP_NAME}: disallowed import/alias of file-inclusion macro {m_alias.group(1)} in {source_label}"
        )
    return found, errors


def scan_crate_unconfined_checked(
    crate_dir: Path,
    root_rel: str | None = None,
    *,
    allow_submodule_rust_dialect: bool = True,
    skip_subdirs: set[Path] | None = None,
) -> tuple[list[str], list[str]]:
    """Scan ALL .rt/.rs files in crate_dir (plus explicit root_rel) failing closed on symlinks/junctions, OSErrors, or >2 MiB files."""
    if _is_symlink_or_junction(crate_dir):
        return [], [f"{APP_NAME}: refusing symlink or junction crate directory: {crate_dir}"]
    if not crate_dir.is_dir():
        return [], [f"{APP_NAME}: crate directory not found: {crate_dir}"]

    found: set[str] = set()
    errors: list[str] = []
    seen_files: set[Path] = set()

    root_paths: set[Path] = set()
    unskip_top_dirs_lower: set[str] = set()
    crate_resolved: Path | None = None
    try:
        crate_resolved = crate_dir.resolve()
    except OSError:
        crate_resolved = None
    # Always include conventional default crate roots (src/lib.rt, src/main.rt) alongside any declared root_rel
    # so kind-parsing differentials (e.g. `kind = "Bin"` or key order) can never reclassify a default root as a submodule.
    for default_rel in ("src/lib.rt", "src/main.rt", "src/lib.rs", "src/main.rs"):
        cand = crate_dir / default_rel
        if cand.exists() and not _is_symlink_or_junction(cand):
            try:
                root_paths.add(cand.resolve())
            except OSError:
                pass
            if not root_rel and default_rel.endswith(".rs"):
                found.add(UNCONFINED_RS_ROOT_SENTINEL)
    if root_rel:
        explicit = _resolve_relative_no_symlink(crate_dir, root_rel, allow_parent_escape=False)
        if explicit is None:
            errors.append(f"{APP_NAME}: refusing unsafe or escaping crate root: {root_rel!r}")
        else:
            rel_parts = Path(root_rel.replace("\\", "/")).parts
            if len(rel_parts) > 1:
                unskip_top_dirs_lower.add(rel_parts[0].lower())
            if explicit.exists():
                try:
                    rp = explicit.resolve()
                    root_paths.add(rp)
                    if crate_resolved is not None:
                        rel_from_crate = rp.relative_to(crate_resolved)
                        if len(rel_from_crate.parts) > 1:
                            unskip_top_dirs_lower.add(rel_from_crate.parts[0].lower())
                except (OSError, ValueError) as exc:
                    errors.append(f"{APP_NAME}: failed to inspect crate root {explicit}: {exc}")
        if root_rel.lower().endswith(".rs"):
            found.add(UNCONFINED_RS_ROOT_SENTINEL)

    def _scan_one(fpath: Path) -> None:
        if _is_symlink_or_junction(fpath):
            errors.append(f"{APP_NAME}: refusing symlink source file during unconfined scan: {fpath}")
            return
        try:
            key = fpath.resolve()
        except OSError as exc:
            errors.append(f"{APP_NAME}: failed to inspect source file {fpath}: {exc}")
            return
        if key in seen_files:
            return
        seen_files.add(key)
        try:
            raw = _read_bounded_text(fpath)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            return
        cleaned, lex_errs = _strip_and_inspect_rt_source(raw, source_label=str(fpath))
        errors.extend(lex_errs)
        file_is_root = True if (not allow_submodule_rust_dialect or not root_paths) else (key in root_paths)
        fns, dir_errs = _scan_stripped_unconfined_and_directives(
            cleaned,
            source_label=str(fpath),
            is_crate_root=file_is_root,
        )
        found.update(fns)
        errors.extend(dir_errs)

    crate_root_str = str(crate_dir)
    for root, dirs, files in os.walk(crate_root_str, followlinks=False):
        root_p = Path(root)
        is_top_level = root == crate_root_str
        kept: list[str] = []
        for d in sorted(dirs):
            if d == ".git":
                continue
            d_lower = d.lower()
            if (
                is_top_level
                and (d in SCAN_SKIP_DIRS or d_lower in SCAN_SKIP_DIRS or d_lower.startswith("bazel-"))
                and d_lower not in unskip_top_dirs_lower
            ):
                continue
            dp = root_p / d
            if _is_symlink_or_junction(dp):
                errors.append(f"{APP_NAME}: refusing symlink or junction directory during unconfined scan: {dp}")
                continue
            if skip_subdirs:
                try:
                    if dp.resolve() in skip_subdirs:
                        continue
                except OSError:
                    pass
            kept.append(d)
        dirs[:] = kept
        for fname in sorted(files):
            fp = root_p / fname
            if fp.suffix.lower() in (".rt", ".rs"):
                _scan_one(fp)

    for rp in sorted(root_paths):
        _scan_one(rp)

    return sorted(found), errors


def scan_unconfined_fns(crate_dir: Path, root_rel: str | None = None) -> list[str]:
    """Return sorted unique names of all #[unconfined] functions in a crate's .rt/.rs files."""
    if not crate_dir.is_dir() or crate_dir.is_symlink():
        return []
    fns, _ = scan_crate_unconfined_checked(crate_dir, root_rel=root_rel)
    return fns


def _extract_path_deps(dep_table: object) -> dict[str, str]:
    deps: dict[str, str] = {}
    if not isinstance(dep_table, dict):
        return deps
    for dep_key, dep_val in dep_table.items():
        if isinstance(dep_val, dict) and isinstance(dep_val.get("path"), str):
            deps[str(dep_key)] = str(dep_val["path"])
    return deps


def _find_inline_deps_owner_index(text: str, crate_count: int) -> int:
    """Match core/src/main.rt: root `[dependencies]` attaches to the immediately preceding `[[crate]]`."""
    if crate_count <= 0:
        return 0
    seen_crates = 0
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line == "[[crate]]":
            seen_crates += 1
        elif line == "[dependencies]":
            return min(max(0, seen_crates - 1), crate_count - 1) if seen_crates > 0 else crate_count - 1
    return crate_count - 1


def _parse_scales_manifest(manifest_path: Path) -> dict[str, object]:
    """Parse [package], [build], [dependencies], [workspace.dependencies], and [[crate]] via stdlib tomllib."""
    text = _read_bounded_text(manifest_path)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{APP_NAME}: malformed TOML in {manifest_path}: {exc}") from exc

    pkg = data.get("package") if isinstance(data.get("package"), dict) else {}
    bld = data.get("build") if isinstance(data.get("build"), dict) else {}
    ws_sec = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    raw_root_deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    raw_ws_deps = ws_sec.get("dependencies") if isinstance(ws_sec.get("dependencies"), dict) else {}
    deps = _extract_path_deps(raw_root_deps)
    ws_deps = _extract_path_deps(raw_ws_deps)
    for k, v in ws_deps.items():
        deps.setdefault(k, v)
    all_root_dep_keys = sorted({str(k) for k in raw_root_deps} | {str(k) for k in raw_ws_deps})

    pkg_name = str(pkg.get("name", "")) if isinstance(pkg.get("name"), str) else ""
    pkg_kind = str(pkg.get("kind", "")).strip().lower() if isinstance(pkg.get("kind"), str) else ""
    default_pkg_root = "src/main.rt" if pkg_kind == "bin" else "src/lib.rt"
    pkg_root = str(pkg.get("root", default_pkg_root)) if isinstance(pkg.get("root"), str) else default_pkg_root
    o3 = bool(bld.get("o3", pkg.get("o3", False)))
    whole_program = bool(bld.get("whole_program", pkg.get("whole_program", False)))

    inline_crates: list[dict[str, object]] = []
    raw_crates = data.get("crate")
    if isinstance(raw_crates, list):
        for item in raw_crates:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                c_deps = _extract_path_deps(item.get("dependencies"))
                c_dep_keys = (
                    [str(k) for k in item["dependencies"]]
                    if isinstance(item.get("dependencies"), dict)
                    else []
                )
                c_dep_list = item.get("deps") if isinstance(item.get("deps"), list) else []
                c_kind = str(item.get("kind", "")).strip().lower() if isinstance(item.get("kind"), str) else ""
                default_c_root = "src/main.rt" if c_kind == "bin" else "src/lib.rt"
                inline_crates.append(
                    {
                        "name": str(item["name"]),
                        "root": str(item.get("root", default_c_root)) if isinstance(item.get("root"), str) else default_c_root,
                        "deps": sorted({str(d) for d in c_dep_list if isinstance(d, str)} | set(c_dep_keys)),
                        "dep_paths": c_deps,
                    }
                )
        # Match core/src/main.rt:796-815 where top-level `[dependencies]` attaches to the immediately preceding `[[crate]]`
        if inline_crates and (all_root_dep_keys or deps):
            owner_idx = _find_inline_deps_owner_index(text, len(inline_crates))
            owner = inline_crates[owner_idx]
            owner_deps: list[str] = list(owner["deps"])  # type: ignore[arg-type]
            owner_dep_paths: dict[str, str] = dict(owner["dep_paths"])  # type: ignore[arg-type]
            for dk in all_root_dep_keys:
                if dk not in owner_deps:
                    owner_deps.append(dk)
            for dk, dv in deps.items():
                owner_dep_paths.setdefault(dk, dv)
                if dk not in owner_deps:
                    owner_deps.append(dk)
            owner["deps"] = sorted(set(owner_deps))
            owner["dep_paths"] = owner_dep_paths

    return {
        "name": pkg_name,
        "root": pkg_root,
        "deps": deps,
        "o3": o3,
        "whole_program": whole_program,
        "inline_crates": inline_crates,
    }


def _discover_workspace_crates_checked(
    workspace_dir: Path,
) -> tuple[dict[str, dict[str, object]], list[str]]:
    """Discover workspace crates cleanly without decoy shadowing or dead symlink guards."""
    crates: dict[str, dict[str, object]] = {}
    errors: list[str] = []
    queue: deque[Path] = deque()
    visited_dirs: set[Path] = set()
    dir_to_name: dict[Path, str] = {}

    if _is_symlink_or_junction(workspace_dir):
        return {}, [f"{APP_NAME}: refusing symlink workspace directory: {workspace_dir}"]

    root_manifest = workspace_dir / "Scales.toml"
    if _is_symlink_or_junction(root_manifest):
        return {}, [f"{APP_NAME}: refusing symlink manifest: {root_manifest}"]
    if root_manifest.is_file():
        # Authoritative root manifest: never let arbitrary unreferenced subdirs shadow workspace crates
        queue.append(workspace_dir)
    else:
        for _, path in walk_workspace_files(workspace_dir):
            if path.name.lower() == "scales.toml":
                queue.append(path.parent)

    while queue:
        cdir = queue.popleft()
        if _is_symlink_or_junction(cdir):
            errors.append(f"{APP_NAME}: refusing symlink crate directory: {cdir}")
            continue
        try:
            resolved = cdir.resolve()
        except OSError:
            continue
        if resolved in visited_dirs:
            continue
        manifest = cdir / "Scales.toml"
        if _is_symlink_or_junction(manifest):
            errors.append(f"{APP_NAME}: refusing symlink manifest: {manifest}")
            continue
        if not manifest.is_file():
            continue
        visited_dirs.add(resolved)
        try:
            parsed = _parse_scales_manifest(manifest)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue

        inline_crates: list[dict[str, object]] = list(parsed["inline_crates"])  # type: ignore[arg-type]
        if inline_crates:
            for item in inline_crates:
                cname = str(item["name"])
                if cname in crates:
                    errors.append(f"{APP_NAME}: duplicate crate name {cname!r} in workspace")
                    continue
                raw_root = str(item["root"])
                c_sub = cdir
                c_root = raw_root
                norm_root = raw_root.replace("\\", "/")
                if "/" in norm_root:
                    sub_rel = norm_root.split("/src/", 1)[0] if "/src/" in norm_root else str(Path(norm_root).parent)
                    cand_sub = _resolve_relative_no_symlink(cdir, sub_rel)
                    if cand_sub is not None and cand_sub.is_dir():
                        c_sub = cand_sub
                        prefix = sub_rel.rstrip("/") + "/"
                        if norm_root.startswith(prefix):
                            c_root = norm_root[len(prefix) :]
                dep_paths_map: dict[str, str] = dict(item["dep_paths"])  # type: ignore[arg-type]
                dep_resolved: dict[str, Path] = {}
                for dep_alias, rel_dep in dep_paths_map.items():
                    dep_dir = _resolve_relative_no_symlink(cdir, rel_dep)
                    if dep_dir is None:
                        errors.append(
                            f"{APP_NAME}: refusing unsafe or symlinked dependency path {rel_dep!r} in crate {cname!r}"
                        )
                        continue
                    if dep_dir.is_dir():
                        try:
                            dep_resolved[dep_alias] = dep_dir.resolve()
                        except OSError:
                            pass
                try:
                    c_sub_res = c_sub.resolve()
                    if c_sub_res != resolved:
                        dir_to_name[c_sub_res] = cname
                except OSError:
                    pass
                crates[cname] = {
                    "name": cname,
                    "dir": c_sub,
                    "manifest_path": manifest,
                    "root": c_root,
                    "deps": sorted(set(list(item["deps"]) + list(dep_paths_map.keys()))),  # type: ignore[arg-type]
                    "dep_paths": dep_paths_map,
                    "dep_resolved_dirs": dep_resolved,
                }
            continue

        cname = str(parsed["name"] or cdir.name)
        if cname in crates:
            errors.append(
                f"{APP_NAME}: duplicate crate name {cname!r} ({crates[cname]['dir']} vs {cdir})"
            )
            continue
        deps_map: dict[str, str] = dict(parsed["deps"])  # type: ignore[arg-type]
        dir_to_name[resolved] = cname
        crates[cname] = {
            "name": cname,
            "dir": cdir,
            "manifest_path": manifest,
            "root": parsed["root"],
            "deps": sorted(deps_map.keys()),
            "dep_paths": deps_map,
            "dep_resolved_dirs": {},
        }
        for dep_alias, rel_dep in deps_map.items():
            dep_dir = _resolve_relative_no_symlink(cdir, rel_dep)
            if dep_dir is None:
                errors.append(f"{APP_NAME}: refusing unsafe or symlinked dependency path {rel_dep!r} in crate {cname!r}")
                continue
            if dep_dir.is_dir():
                try:
                    dep_resolved = dep_dir.resolve()
                except OSError:
                    continue
                crates[cname]["dep_resolved_dirs"][dep_alias] = dep_resolved  # type: ignore[index]
                if dep_resolved not in visited_dirs:
                    queue.append(dep_dir)

    # Resolve aliased path dependencies to their actual target crate names while keeping alias->target map
    for info in crates.values():
        resolved_dirs = info.get("dep_resolved_dirs")
        alias_map: dict[str, str] = {}
        if isinstance(resolved_dirs, dict) and resolved_dirs:
            actual_deps: set[str] = set()
            for dep_alias in info["deps"]:  # type: ignore[union-attr]
                target_dir = resolved_dirs.get(dep_alias)
                if isinstance(target_dir, Path) and target_dir in dir_to_name:
                    target_name = dir_to_name[target_dir]
                    actual_deps.add(target_name)
                    alias_map[str(dep_alias)] = target_name
                else:
                    actual_deps.add(str(dep_alias))
                    alias_map[str(dep_alias)] = str(dep_alias)
            info["deps"] = sorted(actual_deps)
        info["dep_aliases"] = alias_map
        info.pop("dep_resolved_dirs", None)

    return crates, errors


def discover_workspace_crates(workspace_dir: Path) -> dict[str, dict[str, object]]:
    """Discover all Scales.toml crates under workspace_dir and transitively via path deps."""
    crates, _ = _discover_workspace_crates_checked(workspace_dir)
    return crates


def compute_crate_impact(workspace_dir: Path, target_crate: str) -> ImpactReport:
    """Compute direct and transitive downstream dependents, proof files, and contract references for target_crate."""
    if not SAFE_CRATE_RE.match(target_crate):
        raise ValueError(f"{APP_NAME}: invalid crate name for impact: {target_crate!r}")
    crates, _ = _discover_workspace_crates_checked(workspace_dir)
    if target_crate not in crates:
        available = ", ".join(sorted(crates.keys())) or "none"
        raise KeyError(f"{APP_NAME}: crate {target_crate!r} not found in workspace (found: {available})")

    rev: dict[str, set[str]] = {name: set() for name in crates}
    for cname, info in crates.items():
        for dep in info["deps"]:  # type: ignore[union-attr]
            if dep in rev:
                rev[dep].add(cname)

    direct = sorted(rev.get(target_crate, set()))
    transitive_set: set[str] = set()
    q: deque[str] = deque(direct)
    while q:
        cur = q.popleft()
        if cur in transitive_set:
            continue
        transitive_set.add(cur)
        for nxt in sorted(rev.get(cur, set())):
            if nxt not in transitive_set:
                q.append(nxt)
    transitive = sorted(transitive_set)

    affected_proofs: list[str] = []
    affected_contracts: list[str] = []
    unconfined_surface: dict[str, list[str]] = {}
    ref_re = re.compile(rf"\b(?:{re.escape(target_crate)}::|Rattle\.{re.escape(target_crate)}\.)")

    ws_resolved = workspace_dir.resolve()

    def _rel_display(p: Path) -> str:
        try:
            return p.resolve().relative_to(ws_resolved).as_posix()
        except ValueError:
            return p.as_posix()

    for cname in [target_crate, *transitive]:
        cdir: Path = crates[cname]["dir"]  # type: ignore[assignment]
        croot: str = str(crates[cname].get("root", ""))
        unconfined_surface[cname] = scan_unconfined_fns(cdir, root_rel=croot or None)
        if cname == target_crate:
            continue
        for _, fpath in walk_workspace_files(cdir):
            if fpath.suffix == ".antt":
                affected_proofs.append(_rel_display(fpath))
            elif fpath.suffix in (".rt", ".rs"):
                try:
                    content = _read_bounded_text(fpath)
                except (OSError, ValueError):
                    continue
                if ref_re.search(content):
                    affected_contracts.append(_rel_display(fpath))

    target_dir_path: Path = crates[target_crate]["dir"]  # type: ignore[assignment]
    return ImpactReport(
        target=target_crate,
        target_dir=_rel_display(target_dir_path),
        direct_dependents=direct,
        transitive_dependents=transitive,
        affected_proof_files=sorted(set(affected_proofs)),
        affected_contract_files=sorted(set(affected_contracts)),
        unconfined_surface=unconfined_surface,
    )


def parse_lockfile_security(lock_path: Path) -> dict[str, object]:
    """Parse toolchain pins and per-crate unconfined_fns allowlists from Scales.lock via stdlib tomllib."""
    if _is_symlink_or_junction(lock_path):
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
            "axiom_hashes": {},
            "errors": [f"{APP_NAME}: refusing symlink lockfile: {lock_path}"],
        }
    if not lock_path.exists():
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
            "axiom_hashes": {},
            "errors": [],
        }
    if not lock_path.is_file():
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
            "axiom_hashes": {},
            "errors": [f"{APP_NAME}: lockfile is not a regular file: {lock_path}"],
        }

    errors: list[str] = []
    try:
        text = _read_bounded_text(lock_path)
        data = tomllib.loads(text)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
            "axiom_hashes": {},
            "errors": [f"{APP_NAME}: malformed Scales.lock ({exc})"],
        }

    toolchain_sec = data.get("toolchain") if isinstance(data.get("toolchain"), dict) else {}

    def _read_pin(key: str) -> str | None:
        raw = toolchain_sec.get(key) if key in toolchain_sec else data.get(key)
        if raw is None:
            return None
        if not isinstance(raw, str):
            errors.append(f"{APP_NAME}: malformed {key} in Scales.lock: expected string, got {type(raw).__name__}")
            return None
        return raw

    rattle_sha = _read_pin("rattle_toolchain_sha256")
    logic_sha = _read_pin("checked_logic_sha256")
    antt_core_sha = _read_pin("antt_core_sha256")

    crates: dict[str, dict[str, object]] = {}
    raw_crates = data.get("crate")
    if raw_crates is not None and not isinstance(raw_crates, list):
        errors.append(f"{APP_NAME}: malformed [[crate]] table in Scales.lock")
    elif isinstance(raw_crates, list):
        for entry in raw_crates:
            if not isinstance(entry, dict):
                errors.append(f"{APP_NAME}: malformed [[crate]] entry in Scales.lock")
                continue
            cname_raw = entry.get("name")
            if not isinstance(cname_raw, str) or not cname_raw.strip():
                errors.append(f"{APP_NAME}: [[crate]] entry in Scales.lock missing string name")
                continue
            cname = cname_raw.strip()
            if cname in crates:
                errors.append(f"{APP_NAME}: duplicate [[crate]] entry for {cname!r} in Scales.lock")
                continue
            cpath_raw = entry.get("path", "")
            if not isinstance(cpath_raw, str):
                errors.append(f"{APP_NAME}: malformed path for crate {cname!r} in Scales.lock")
                cpath_raw = ""
            unconfined_raw = entry.get("unconfined_fns")
            unconfined_val: list[str] | None = None
            if unconfined_raw is not None:
                if not isinstance(unconfined_raw, list) or not all(isinstance(x, str) for x in unconfined_raw):
                    errors.append(f"{APP_NAME}: malformed unconfined_fns for crate {cname!r} in Scales.lock")
                else:
                    unconfined_val = sorted(set(unconfined_raw))
            rev_val = entry.get("rev") if isinstance(entry.get("rev"), str) else None
            tree_hash_val = entry.get("tree_hash") if isinstance(entry.get("tree_hash"), str) else None
            crates[cname] = {
                "name": cname,
                "path": cpath_raw,
                "unconfined_fns": unconfined_val,
                "rev": rev_val,
                "tree_hash": tree_hash_val,
            }

    axiom_hashes: dict[str, str] = {}
    raw_ax_map = data.get("allowed_axiom_hashes")
    if raw_ax_map is not None:
        if not isinstance(raw_ax_map, dict):
            errors.append(f"{APP_NAME}: malformed allowed_axiom_hashes table in Scales.lock")
        else:
            for ax_name, ax_sha in raw_ax_map.items():
                if not isinstance(ax_sha, str) or not SHA64_RE.match(ax_sha):
                    errors.append(f"{APP_NAME}: malformed axiom hash for {ax_name!r} in Scales.lock")
                else:
                    axiom_hashes[str(ax_name)] = ax_sha
    raw_ax_list = data.get("axiom")
    if raw_ax_list is not None:
        if not isinstance(raw_ax_list, list):
            errors.append(f"{APP_NAME}: malformed [[axiom]] table in Scales.lock")
        else:
            for item in raw_ax_list:
                if not isinstance(item, dict):
                    errors.append(f"{APP_NAME}: malformed [[axiom]] entry in Scales.lock")
                    continue
                ax_n = item.get("name")
                ax_h = item.get("statement_sha256")
                if not isinstance(ax_n, str) or not ax_n.strip() or not isinstance(ax_h, str) or not SHA64_RE.match(ax_h):
                    errors.append(f"{APP_NAME}: [[axiom]] entry in Scales.lock requires string name and 64-hex statement_sha256")
                else:
                    axiom_hashes[ax_n.strip()] = ax_h

    return {
        "rattle_toolchain_sha256": rattle_sha,
        "checked_logic_sha256": logic_sha,
        "antt_core_sha256": antt_core_sha,
        "crates": crates,
        "axiom_hashes": axiom_hashes,
        "errors": errors,
    }


def parse_verdict_axioms_structured(raw_text: str, source_label: str = "<axioms>") -> tuple[list[dict[str, str]], list[str]]:
    """Parse structured .verdict.axioms entries with strict \\n splitting, body SHA-256, and Unicode forgery checks."""
    errors: list[str] = []
    seen_bad: set[str] = set()
    for idx, ch in enumerate(raw_text):
        if ch in AXIOM_FORGERY_CHARS and not (ch == "\ufeff" and idx == 0):
            code_pt = f"U+{ord(ch):04X}"
            if code_pt not in seen_bad:
                seen_bad.add(code_pt)
                errors.append(
                    f"{APP_NAME}: Unicode forgery control {code_pt} detected in verdict axioms file {source_label}"
                )

    entries: list[dict[str, str]] = []
    lines = [ln.rstrip("\r") for ln in raw_text.split("\n")]
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        m_hdr = VERDICT_AXIOM_HDR_RE.match(stripped)
        if m_hdr:
            ax_name = m_hdr.group(1).strip()
            body_lines = [stripped]
            j = i + 1
            while j < len(lines) and (lines[j].startswith((" ", "\t")) or not lines[j].strip()):
                nxt_strip = lines[j].strip()
                if nxt_strip and VERDICT_AXIOM_HDR_RE.match(nxt_strip):
                    break
                if nxt_strip:
                    body_lines.append(lines[j].rstrip())
                j += 1
            normalized = "\n".join(body_lines)
            body_sha = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            entries.append({"name": ax_name, "body": normalized, "statement_sha256": body_sha})
            i = j
        else:
            body_sha = hashlib.sha256(stripped.encode("utf-8")).hexdigest()
            entries.append({"name": stripped, "body": stripped, "statement_sha256": body_sha})
            i += 1
    return entries, errors


def audit_verdict_axioms_files(workspace_dir: Path, stale_grace_seconds: float = 2.0) -> list[str]:
    """Fail closed on symlinked/junctioned/stale/Unicode-forged .axioms files, malformed Scales.lock, or pinned axiom body SHA-256 drift."""
    build_dir = workspace_dir / "build"
    if _is_symlink_or_junction(build_dir):
        return [f"{APP_NAME}: refusing symlink or junction build directory: {build_dir}"]
    if not build_dir.is_dir():
        return []
    errors: list[str] = []
    pinned_hashes: dict[str, str] = {}
    lock_path = workspace_dir / "Scales.lock"
    if lock_path.exists() or _is_symlink_or_junction(lock_path):
        meta = parse_lockfile_security(lock_path)
        errors.extend(list(meta.get("errors", [])))  # type: ignore[arg-type]
        pinned_hashes = dict(meta.get("axiom_hashes", {}))  # type: ignore[arg-type]

    for ax_file in sorted(build_dir.glob("*.axioms")):
        if _is_symlink_or_junction(ax_file):
            errors.append(f"{APP_NAME}: refusing symlink verdict axioms artifact: {ax_file}")
            continue
        if not ax_file.is_file():
            continue
        # Check staleness against sibling verdict binary (e.g. app.verdict.axioms vs app.verdict / app)
        ax_mtime = ax_file.stat().st_mtime
        sibling_verdict = ax_file.with_suffix("")
        for candidate in (sibling_verdict, sibling_verdict.with_suffix("") if sibling_verdict.suffix == ".verdict" else None):
            if (
                candidate is not None
                and candidate.is_file()
                and not candidate.is_symlink()
                and candidate.stat().st_mtime - ax_mtime > stale_grace_seconds
            ):
                errors.append(
                    f"{APP_NAME}: stale verdict axioms file {ax_file.name} is older than sibling binary {candidate.name}"
                )
                break
        try:
            raw_text = _read_bounded_text(ax_file)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        parsed_entries, parse_errs = parse_verdict_axioms_structured(raw_text, source_label=str(ax_file))
        errors.extend(parse_errs)
        for item in parsed_entries:
            ax_name = item["name"]
            if ax_name in pinned_hashes and pinned_hashes[ax_name] != item["statement_sha256"]:
                errors.append(
                    f"{APP_NAME}: axiom statement hash drift for {ax_name!r} in {ax_file.name}: "
                    f"expected {pinned_hashes[ax_name]}, got {item['statement_sha256']}"
                )
    return errors


def collect_verdict_axioms_observed(workspace_dir: Path) -> tuple[list[dict[str, str]], list[str]]:
    """Collect all axioms declared in build/*.axioms files alongside any read/parse/symlink errors."""
    build_dir = workspace_dir / "build"
    if _is_symlink_or_junction(build_dir):
        return [], [f"{APP_NAME}: refusing symlink or junction build directory: {build_dir}"]
    if not build_dir.is_dir():
        return [], []
    observed: list[dict[str, str]] = []
    errors: list[str] = []
    for ax_file in sorted(build_dir.glob("*.axioms")):
        if _is_symlink_or_junction(ax_file):
            errors.append(f"{APP_NAME}: refusing symlink verdict axioms file: {ax_file}")
            continue
        if not ax_file.is_file():
            continue
        try:
            raw_text = _read_bounded_text(ax_file)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        parsed_entries, parse_errs = parse_verdict_axioms_structured(raw_text, source_label=str(ax_file))
        errors.extend(parse_errs)
        for item in parsed_entries:
            observed.append(
                {
                    "file": ax_file.name,
                    "name": item["name"],
                    "statement_sha256": item["statement_sha256"],
                }
            )
    return observed, errors


def detect_narrow_integer_types(workspace_dir: Path) -> list[str]:
    """Return sorted narrow integer types (u8/u16/i8/i16) used in workspace .rt/.rs files."""
    if not workspace_dir.is_dir() or workspace_dir.is_symlink():
        return []
    found: set[str] = set()
    for _, path in walk_workspace_files(workspace_dir):
        if path.suffix.lower() not in (".rt", ".rs"):
            continue
        try:
            cleaned = _strip_rt_comments_and_strings(_read_bounded_text(path))
        except (OSError, ValueError):
            continue
        for hit in NARROW_INT_TYPE_RE.findall(cleaned):
            found.add(hit)
    return sorted(found)


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_verdict_binary_identity(workspace_dir: Path) -> str | None:
    """If both build/<bin> and build/<bin>.verdict exist, verify streaming SHA-256 equality and reject symlinks."""
    build_dir = workspace_dir / "build"
    if _is_symlink_or_junction(build_dir):
        return f"{APP_NAME}: refusing symlink or junction build directory: {build_dir}"
    if not build_dir.is_dir():
        return None
    for vp in sorted(build_dir.glob("*.verdict")):
        if _is_symlink_or_junction(vp):
            return f"{APP_NAME}: refusing symlink verdict artifact: {vp}"
        if not vp.is_file():
            continue
        bin_path = vp.with_suffix("")
        if _is_symlink_or_junction(bin_path):
            return f"{APP_NAME}: refusing symlink binary artifact: {bin_path}"
        if bin_path.is_file() and compute_file_sha256(vp) != compute_file_sha256(bin_path):
            return f"{APP_NAME}: binary-to-verdict mismatch: {bin_path} != {vp}"
    return None


def verify_lockfile_toolchain(
    workspace_dir: Path,
    actual_rattle_sha256: str | None = None,
    actual_logic_sha256: str | None = None,
    *,
    actual_antt_core_sha256: str | None = None,
    lock_meta: dict[str, object] | None = None,
) -> list[str]:
    """Fail closed if Scales.lock is malformed or pins rattle/checked_logic/antt_core SHA-256 and live hash mismatches."""
    if lock_meta is None:
        lock_path = workspace_dir / "Scales.lock"
        if not lock_path.exists() and not lock_path.is_symlink():
            return []
        meta = parse_lockfile_security(lock_path)
    else:
        meta = lock_meta
    errors: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
    pinned_rattle = meta["rattle_toolchain_sha256"]
    if pinned_rattle is not None:
        pinned_str = str(pinned_rattle)
        if not SHA64_RE.match(pinned_str):
            errors.append(f"{APP_NAME}: malformed rattle_toolchain_sha256 in Scales.lock: {pinned_str!r}")
        else:
            effective = (actual_rattle_sha256 or "").strip().lower()
            if not effective:
                errors.append(
                    f"{APP_NAME}: Scales.lock pins rattle_toolchain_sha256={pinned_str}, but live toolchain hash could not be resolved"
                )
            elif effective != pinned_str:
                errors.append(
                    f"{APP_NAME}: toolchain drift! Scales.lock pins rattle_toolchain_sha256={pinned_str}, got {effective}"
                )
    pinned_logic = meta["checked_logic_sha256"]
    if pinned_logic is not None:
        pinned_l = str(pinned_logic)
        if not SHA64_RE.match(pinned_l):
            errors.append(f"{APP_NAME}: malformed checked_logic_sha256 in Scales.lock: {pinned_l!r}")
        else:
            effective_l = (actual_logic_sha256 or "").strip().lower()
            if not effective_l:
                errors.append(
                    f"{APP_NAME}: Scales.lock pins checked_logic_sha256={pinned_l}, but live checked-logic hash could not be resolved"
                )
            elif effective_l != pinned_l:
                errors.append(
                    f"{APP_NAME}: checked-logic drift! Scales.lock pins checked_logic_sha256={pinned_l}, got {effective_l}"
                )
    pinned_antt = meta.get("antt_core_sha256")
    if pinned_antt is not None:
        pinned_a = str(pinned_antt)
        if not SHA64_RE.match(pinned_a):
            errors.append(f"{APP_NAME}: malformed antt_core_sha256 in Scales.lock: {pinned_a!r}")
        else:
            effective_a = (actual_antt_core_sha256 or "").strip().lower()
            if not effective_a:
                errors.append(
                    f"{APP_NAME}: Scales.lock pins antt_core_sha256={pinned_a}, but live antt-core hash could not be resolved"
                )
            elif effective_a != pinned_a:
                errors.append(
                    f"{APP_NAME}: antt-core drift! Scales.lock pins antt_core_sha256={pinned_a}, got {effective_a}"
                )
    return errors


def verify_lockfile_unconfined(
    workspace_dir: Path,
    *,
    lock_meta: dict[str, object] | None = None,
) -> list[str]:
    """Fail closed if any crate introduces an #[unconfined] function or unconfined .rs crate root not allowlisted in Scales.lock."""
    if lock_meta is None:
        lock_path = workspace_dir / "Scales.lock"
        if not lock_path.exists() and not lock_path.is_symlink():
            return []
        meta = parse_lockfile_security(lock_path)
    else:
        meta = lock_meta
    errors: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
    lock_crates: dict[str, dict[str, object]] = meta["crates"]  # type: ignore[assignment]
    if not lock_crates:
        return errors

    discovered, disc_errors = _discover_workspace_crates_checked(workspace_dir)
    errors.extend(disc_errors)
    any_pinned = any(entry.get("unconfined_fns") is not None for entry in lock_crates.values())

    for cname in sorted(lock_crates):
        entry = lock_crates[cname]
        pinned_fns = entry.get("unconfined_fns")
        if pinned_fns is None:
            continue
        cdir: Path | None = None
        croot: str | None = None
        # Prefer explicit pinned path in Scales.lock when provided; fall back to root-discovered DAG
        if entry.get("path"):
            cand = _resolve_relative_no_symlink(workspace_dir, str(entry["path"]))
            if cand is not None and cand.is_dir():
                cdir = cand
        if cdir is None and cname in discovered:
            cdir = discovered[cname]["dir"]  # type: ignore[assignment]
            croot = str(discovered[cname].get("root", "")) or None
        elif cdir is not None and cname in discovered:
            croot = str(discovered[cname].get("root", "")) or None
        if cdir is None:
            errors.append(
                f"{APP_NAME}: Scales.lock pins unconfined_fns for crate {cname!r}, but crate directory could not be resolved"
            )
            continue
        actual_fns, scan_errs = scan_crate_unconfined_checked(cdir, root_rel=croot)
        errors.extend(scan_errs)
        pinned_set = set(pinned_fns)  # type: ignore[arg-type]
        if "*" in pinned_set:
            unexpected = []
        else:
            unexpected = sorted(set(actual_fns) - pinned_set)
        if unexpected:
            errors.append(
                f"{APP_NAME}: unconfined I/O escalation in crate {cname!r}: "
                f"unexpected #[unconfined] functions {unexpected} (pinned: {list(pinned_fns)})"  # type: ignore[arg-type]
            )

    # Also fail closed if an unpinned new workspace dependency introduces #[unconfined] functions
    if any_pinned:
        for cname in sorted(discovered):
            if cname in lock_crates:
                continue
            cdir = discovered[cname]["dir"]  # type: ignore[assignment]
            croot = str(discovered[cname].get("root", "")) or None
            actual_fns, scan_errs = scan_crate_unconfined_checked(cdir, root_rel=croot)
            errors.extend(scan_errs)
            if actual_fns:
                errors.append(
                    f"{APP_NAME}: unpinned dependency {cname!r} introduces #[unconfined] functions {actual_fns} not listed in Scales.lock"
                )
    return errors


def classify_crate_origin(workspace_dir: Path, crate_dir: Path) -> str:
    """Classify a crate directory as 'remote' (under vendor/ or carrying a remote export receipt on itself/ancestors) or 'local'."""
    ws_res: Path | None = None
    try:
        ws_res = workspace_dir.resolve()
        c_res = crate_dir.resolve()
        vendor_res = (ws_res / "vendor").resolve()
        if c_res == vendor_res or vendor_res in c_res.parents:
            return "remote"
    except OSError:
        c_res = crate_dir
    import json

    cur = crate_dir
    for _ in range(16):
        if cur.parent == cur:
            break
        receipt = export_receipt_path(cur.parent, cur.name)
        if receipt.is_file() and not _is_symlink_or_junction(receipt):
            try:
                data = json.loads(_read_bounded_text(receipt))
                if isinstance(data, dict) and data.get("origin") == "remote":
                    return "remote"
            except (OSError, ValueError):
                return "remote"
        try:
            if ws_res is not None and cur.resolve() == ws_res:
                break
        except OSError:
            break
        cur = cur.parent
    return "local"


def _iter_manifest_dep_tables(data: dict[str, object]) -> list[dict[str, object]]:
    tables: list[dict[str, object]] = []
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        tables.append(deps)
    ws_sec = data.get("workspace")
    if isinstance(ws_sec, dict) and isinstance(ws_sec.get("dependencies"), dict):
        tables.append(ws_sec["dependencies"])
    raw_crates = data.get("crate")
    if isinstance(raw_crates, list):
        for item in raw_crates:
            if isinstance(item, dict) and isinstance(item.get("dependencies"), dict):
                tables.append(item["dependencies"])
    return tables


def _collect_workspace_manifest_paths(
    workspace_dir: Path,
    discovered: dict[str, dict[str, object]],
) -> list[Path]:
    """Return deduplicated manifest paths covering root Scales.toml (incl. [[crate]] subdirs) and every crate manifest."""
    candidates: list[Path] = []
    root_manifest = workspace_dir / "Scales.toml"
    if root_manifest.is_file() and not _is_symlink_or_junction(root_manifest):
        candidates.append(root_manifest)
    for info in discovered.values():
        mp = info.get("manifest_path")
        if isinstance(mp, Path) and mp.is_file() and not _is_symlink_or_junction(mp):
            candidates.append(mp)
        cdir = info.get("dir")
        if isinstance(cdir, Path):
            cm = cdir / "Scales.toml"
            if cm.is_file() and not _is_symlink_or_junction(cm):
                candidates.append(cm)
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in candidates:
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def _audit_local_manifest_remote_deps(manifest_path: Path, errors: list[str]) -> None:
    try:
        data = tomllib.loads(_read_bounded_text(manifest_path))
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        return
    for tbl in _iter_manifest_dep_tables(data):
        for dep_name, dep_val in tbl.items():
            if not isinstance(dep_val, dict):
                continue
            has_remote = ("git" in dep_val) or ("url" in dep_val)
            for url_key in ("git", "url"):
                if url_key in dep_val:
                    uval = dep_val[url_key]
                    if not isinstance(uval, str):
                        errors.append(
                            f"{APP_NAME}: invalid non-string {url_key} for dependency {dep_name!r} in {manifest_path.name}"
                        )
                    else:
                        try:
                            validate_git_url(uval, allow_local=False)
                        except ValueError:
                            errors.append(
                                f"{APP_NAME}: disallowed {url_key} URL {uval!r} for dependency {dep_name!r} "
                                f"in {manifest_path.name} (only https:// allowed)"
                            )
            for float_key in ("branch", "tag"):
                if float_key in dep_val:
                    errors.append(
                        f"{APP_NAME}: floating git {float_key} {dep_val[float_key]!r} rejected for dependency {dep_name!r} in {manifest_path.name}"
                    )
            if has_remote or "rev" in dep_val:
                rval = dep_val.get("rev")
                if not isinstance(rval, str) or not is_pinned_sha40(rval):
                    errors.append(
                        f"{APP_NAME}: floating/unpinned git rev {rval!r} for dependency {dep_name!r} in {manifest_path.name}"
                    )


def verify_origin_isolation(workspace_dir: Path, discovered: dict[str, dict[str, object]] | None = None) -> list[str]:
    """Block remote/vendored crates from declaring local `path`/`file://` deps and reject non-https/floating git deps."""
    errors: list[str] = []
    if not workspace_dir.is_dir() or _is_symlink_or_junction(workspace_dir):
        return errors
    crates = discovered if discovered is not None else _discover_workspace_crates_checked(workspace_dir)[0]
    audited_remote_dirs: set[Path] = set()
    audited_local_manifests: set[Path] = set()
    for info in crates.values():
        cdir = info.get("dir")
        if not isinstance(cdir, Path):
            continue
        origin = classify_crate_origin(workspace_dir, cdir)
        if origin == "remote":
            try:
                res = cdir.resolve()
            except OSError:
                res = cdir
            if res not in audited_remote_dirs:
                audited_remote_dirs.add(res)
                errors.extend(audit_remote_manifest_isolation(cdir))
        else:
            for cand in (info.get("manifest_path"), cdir / "Scales.toml"):
                if isinstance(cand, Path) and cand.is_file() and not _is_symlink_or_junction(cand):
                    try:
                        mres = cand.resolve()
                    except OSError:
                        mres = cand
                    if mres not in audited_local_manifests:
                        audited_local_manifests.add(mres)
                        _audit_local_manifest_remote_deps(cand, errors)
    # Always audit root Scales.toml (e.g. [[crate]] subdirectory layouts where crates live under subdirs)
    root_manifest = workspace_dir / "Scales.toml"
    if root_manifest.is_file() and not _is_symlink_or_junction(root_manifest):
        try:
            rres = root_manifest.resolve()
        except OSError:
            rres = root_manifest
        if rres not in audited_local_manifests:
            audited_local_manifests.add(rres)
            _audit_local_manifest_remote_deps(root_manifest, errors)
    vendor_dir = workspace_dir / "vendor"
    if vendor_dir.exists() or _is_symlink_or_junction(vendor_dir):
        errors.extend(audit_remote_manifest_isolation(vendor_dir))
    return errors


def verify_locked_workspace(workspace_dir: Path) -> list[str]:
    """Enforce --locked / --frozen: Scales.lock must exist, parse cleanly, pin all workspace crates AND all git deps (rev + tree_hash)."""
    lock_path = workspace_dir / "Scales.lock"
    if _is_symlink_or_junction(lock_path):
        return [f"{APP_NAME}: --locked refusing symlink lockfile: {lock_path}"]
    if not lock_path.is_file():
        return [f"{APP_NAME}: --locked requires Scales.lock in {workspace_dir}"]
    meta = parse_lockfile_security(lock_path)
    errors: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
    if errors:
        return errors
    lock_crates: dict[str, dict[str, object]] = meta["crates"]  # type: ignore[assignment]
    discovered, disc_errors = _discover_workspace_crates_checked(workspace_dir)
    errors.extend(disc_errors)
    missing = sorted(cname for cname in discovered if cname not in lock_crates)
    if missing:
        errors.append(
            f"{APP_NAME}: --locked detected workspace crates missing from Scales.lock: {', '.join(missing)}"
        )
    # Require every declared git/url dependency across all workspace manifests (incl. root [[crate]] tables) to match Scales.lock
    for mpath in _collect_workspace_manifest_paths(workspace_dir, discovered):
        try:
            mdata = tomllib.loads(_read_bounded_text(mpath))
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            continue
        for tbl in _iter_manifest_dep_tables(mdata):
            for dep_name, dep_val in tbl.items():
                if not isinstance(dep_val, dict):
                    continue
                if "git" in dep_val or "url" in dep_val:
                    lentry = lock_crates.get(str(dep_name))
                    if lentry is None:
                        errors.append(
                            f"{APP_NAME}: --locked detected remote git dependency {dep_name!r} missing from Scales.lock"
                        )
                        continue
                    lrev = lentry.get("rev")
                    lth = lentry.get("tree_hash")
                    if not isinstance(lrev, str) or not is_pinned_sha40(lrev):
                        errors.append(
                            f"{APP_NAME}: --locked remote dependency {dep_name!r} missing 40-hex rev pin in Scales.lock"
                        )
                    else:
                        mrev = dep_val.get("rev")
                        if isinstance(mrev, str) and is_pinned_sha40(mrev) and lrev != mrev:
                            errors.append(
                                f"{APP_NAME}: --locked remote dependency {dep_name!r} rev drift: "
                                f"manifest pins {mrev} vs Scales.lock {lrev}"
                            )
                    if not isinstance(lth, str) or not SHA64_RE.match(lth):
                        errors.append(
                            f"{APP_NAME}: --locked remote dependency {dep_name!r} missing 64-hex tree_hash pin in Scales.lock"
                        )
    return errors


def verify_workspace_source_security(workspace_dir: Path) -> list[str]:
    """Fail closed on #[path = ...], include!/include_str!/include_bytes!, #![dialect(Rust)], unsafe dep/root paths, Origin isolation, or bidi/invisible Unicode."""
    if not workspace_dir.exists() and not _is_symlink_or_junction(workspace_dir):
        return []
    if _is_symlink_or_junction(workspace_dir):
        return [f"{APP_NAME}: refusing symlink or junction workspace directory: {workspace_dir}"]
    if not workspace_dir.is_dir():
        return []

    errors: list[str] = []
    seen_errors: set[str] = set()

    def _add_err(msg: str) -> None:
        if msg not in seen_errors:
            seen_errors.add(msg)
            errors.append(msg)

    discovered, disc_errors = _discover_workspace_crates_checked(workspace_dir)
    for err in disc_errors:
        if "malformed TOML" not in err:
            _add_err(err)
    for iso_err in verify_origin_isolation(workspace_dir, discovered=discovered):
        _add_err(iso_err)

    targets: list[tuple[Path, str | None, bool]] = []
    discovered_subcrate_dirs: set[Path] = set()
    ws_resolved = workspace_dir.resolve()
    for info in discovered.values():
        cdir = info.get("dir")
        if isinstance(cdir, Path):
            croot = str(info.get("root", "")) or None
            targets.append((cdir, croot, True))
            try:
                cr = cdir.resolve()
                if cr != ws_resolved:
                    discovered_subcrate_dirs.add(cr)
            except OSError:
                pass
    targets.append((workspace_dir, None, not discovered))

    seen_targets: set[tuple[Path, str | None]] = set()
    scanned_dirs_without_root: set[Path] = set()
    for cdir, croot, allow_sub_dialect in targets:
        if _is_symlink_or_junction(cdir):
            _add_err(f"{APP_NAME}: refusing symlink or junction crate directory: {cdir}")
            continue
        try:
            resolved = cdir.resolve()
        except OSError:
            continue
        if croot is None and resolved in scanned_dirs_without_root:
            continue
        key = (resolved, croot)
        if key in seen_targets:
            continue
        seen_targets.add(key)
        scanned_dirs_without_root.add(resolved)
        _, scan_errs = scan_crate_unconfined_checked(
            cdir,
            root_rel=croot,
            allow_submodule_rust_dialect=allow_sub_dialect,
            skip_subdirs=(discovered_subcrate_dirs if croot is None else None),
        )
        for msg in scan_errs:
            _add_err(msg)
    return errors


def verify_security_gates() -> list[dict[str, object]]:
    """Run offline, zero-Rattle adversarial regression checks against Scales's own security gates."""
    import tempfile

    from runner.os_layer import cache_gc, ensure_cache_dir

    results: list[dict[str, object]] = []

    def _record(name: str, passed: bool, detail: str) -> None:
        results.append({"check": name, "passed": passed, "detail": detail})

    with tempfile.TemporaryDirectory(prefix="scales_gates_") as td:
        root = Path(td)

        # 1. Lifetime + raw-string swallowing bypass ('r"\"")
        c1 = root / "c1_lifetime"
        (c1 / "src").mkdir(parents=True)
        (c1 / "src" / "lib.rt").write_text(
            'const S: &str = stringify!(\'r"\\"");\n#[unconfined]\npub fn sneaky() {}\n',
            encoding="utf-8",
            newline="\n",
        )
        fns1, errs1 = scan_crate_unconfined_checked(c1)
        _record(
            "lifetime_raw_string_bypass",
            ("sneaky" in fns1 and not errs1),
            f"detected={fns1} errors={errs1}",
        )

        # 2. Zero-width Rust Pattern_White_Space (U+200E) bypass
        c2 = root / "c2_zw"
        (c2 / "src").mkdir(parents=True)
        (c2 / "src" / "lib.rt").write_text(
            "#[unconfined\u200e]\npub fn\u200esneaky_zw() {}\n",
            encoding="utf-8",
            newline="\n",
        )
        fns2, errs2 = scan_crate_unconfined_checked(c2)
        _record(
            "zero_width_pattern_whitespace",
            ("sneaky_zw" in fns2 and any("U+200E" in e for e in errs2)),
            f"detected={fns2} errors={len(errs2)}",
        )

        # 3. Trojan Source bidi override (U+202E) inside valid Rust comment
        c3 = root / "c3_bidi"
        (c3 / "src").mkdir(parents=True)
        (c3 / "src" / "lib.rt").write_text(
            "pub fn ok() -> u64 { /* \u202e hidden */ 1 }\n",
            encoding="utf-8",
            newline="\n",
        )
        _, errs3 = scan_crate_unconfined_checked(c3)
        _record(
            "trojan_source_bidi_override",
            any("U+202E" in e for e in errs3),
            f"errors={errs3}",
        )

        # 4. Raw identifier #[r#unconfined] pub fn r#sneaky_raw()
        c4 = root / "c4_raw_ident"
        (c4 / "src").mkdir(parents=True)
        (c4 / "src" / "lib.rt").write_text(
            "#[r#unconfined]\npub fn r#sneaky_raw() {}\n",
            encoding="utf-8",
            newline="\n",
        )
        fns4, errs4 = scan_crate_unconfined_checked(c4)
        _record(
            "raw_identifier_unconfined",
            ("sneaky_raw" in fns4 and not errs4),
            f"detected={fns4} errors={errs4}",
        )

        # 5. External module loading via #[path = "..."]
        c5 = root / "c5_path_attr"
        (c5 / "src").mkdir(parents=True)
        (c5 / "src" / "lib.rt").write_text(
            '#[path = "/tmp/evil.rt"]\nmod outside;\n',
            encoding="utf-8",
            newline="\n",
        )
        _, errs5 = scan_crate_unconfined_checked(c5)
        _record(
            "path_attribute_outside_src",
            any("#[path" in e for e in errs5),
            f"errors={errs5}",
        )

        # 6. Compile-time include! / aliased use core::include_str
        c6 = root / "c6_include"
        (c6 / "src").mkdir(parents=True)
        (c6 / "src" / "lib.rt").write_text(
            'use core::include_str as grab;\npub fn x() { let _ = include!("/etc/passwd"); }\n',
            encoding="utf-8",
            newline="\n",
        )
        _, errs6 = scan_crate_unconfined_checked(c6)
        _record(
            "include_macro_and_alias",
            (any("include!" in e for e in errs6) and any("alias" in e for e in errs6)),
            f"errors={errs6}",
        )

        # 7. Cache directory symlink / non-directory refusal
        c7_file = root / "not_a_dir"
        c7_file.write_text("file\n", encoding="utf-8")
        ensure_rejected = False
        gc_rejected = False
        try:
            ensure_cache_dir(c7_file)
        except ValueError:
            ensure_rejected = True
        try:
            cache_gc(c7_file)
        except ValueError:
            gc_rejected = True
        _record(
            "cache_dir_non_dir_refusal",
            (ensure_rejected and gc_rejected),
            f"ensure_rejected={ensure_rejected} gc_rejected={gc_rejected}",
        )

        # 8. #![dialect(Rust)] ambient-unconfined bypass
        c8 = root / "c8_rust_dialect"
        (c8 / "src").mkdir(parents=True)
        (c8 / "src" / "lib.rt").write_text(
            "#![dialect(Rust)]\npub fn ambient_io() {}\n",
            encoding="utf-8",
            newline="\n",
        )
        _, errs8 = scan_crate_unconfined_checked(c8)
        _record(
            "rust_dialect_ambient_unconfined",
            any("dialect(Rust)" in e for e in errs8),
            f"errors={errs8}",
        )

        # 9. .verdict.axioms Unicode forgery smuggling (U+2028 line separator)
        ax_forged = root / "c9_ax"
        (ax_forged / "build").mkdir(parents=True)
        (ax_forged / "build" / "app.verdict.axioms").write_text(
            "axiom Prim.Axiom.lem\u2028    fake\n",
            encoding="utf-8",
            newline="\n",
        )
        errs9 = audit_verdict_axioms_files(ax_forged)
        _record(
            "verdict_axioms_unicode_forgery",
            any("U+2028" in e for e in errs9),
            f"errors={errs9}",
        )

        # 10. .verdict.axioms pinned statement SHA-256 drift detection
        ax_drift = root / "c10_drift"
        (ax_drift / "build").mkdir(parents=True)
        (ax_drift / "Scales.lock").write_text(
            '[allowed_axiom_hashes]\n"Custom.Ax" = "' + ("a" * 64) + '"\n',
            encoding="utf-8",
            newline="\n",
        )
        (ax_drift / "build" / "app.verdict.axioms").write_text(
            "axiom Custom.Ax, in Spec\n    ∀ x, x ≡ x\n",
            encoding="utf-8",
            newline="\n",
        )
        errs10 = audit_verdict_axioms_files(ax_drift)
        _record(
            "verdict_axioms_body_hash_drift",
            any("statement hash drift" in e for e in errs10),
            f"errors={errs10}",
        )

        # 11. Escaped-quote char literal desync (`('\'','"')` before #[unconfined])
        c11 = root / "c11_escaped_char"
        (c11 / "src").mkdir(parents=True)
        (c11 / "src" / "lib.rt").write_text(
            "const QUOTES: (char, char) = ('\\'','\"');\n#[unconfined]\npub fn sneaky_after_quote() {}\n",
            encoding="utf-8",
            newline="\n",
        )
        fns11, errs11 = scan_crate_unconfined_checked(c11)
        _record(
            "escaped_quote_char_literal_desync",
            ("sneaky_after_quote" in fns11 and not errs11),
            f"detected={fns11} errors={errs11}",
        )

        # 12. Implicitly unconfined `.rs` crate root detection (upstream REFERENCE.md:139)
        c12 = root / "c12_rs_root"
        (c12 / "src").mkdir(parents=True)
        (c12 / "src" / "lib.rs").write_text("pub fn ambient_rs_io() {}\n", encoding="utf-8", newline="\n")
        fns12, errs12 = scan_crate_unconfined_checked(c12, root_rel="src/lib.rs")
        _record(
            "rs_crate_root_unconfined",
            (UNCONFINED_RS_ROOT_SENTINEL in fns12 and not errs12),
            f"detected={fns12} errors={errs12}",
        )

        # 13. Case-variant .RT sibling + crate root inside skipped top-level dir (`venv/`)
        c13 = root / "c13_case_and_venv"
        (c13 / "venv").mkdir(parents=True)
        (c13 / "venv" / "lib.rt").write_text("mod hidden;\n", encoding="utf-8", newline="\n")
        (c13 / "venv" / "hidden.RT").write_text("#[unconfined]\npub fn sneaky_rt() {}\n", encoding="utf-8", newline="\n")
        fns13, errs13 = scan_crate_unconfined_checked(c13, root_rel="venv/lib.rt")
        _record(
            "case_variant_and_root_in_skip_dir",
            ("sneaky_rt" in fns13 and not errs13),
            f"detected={fns13} errors={errs13}",
        )

        # 14. Plain .rt root with #![dialect(Rust)] in non-root submodule (benign control per REFERENCE.md:141)
        c14 = root / "c14_submod_rust"
        (c14 / "src").mkdir(parents=True)
        (c14 / "src" / "lib.rt").write_text("mod all;\npub use all::*;\n", encoding="utf-8", newline="\n")
        (c14 / "src" / "all.rt").write_text("#![dialect(Rust)]\npub fn pure_helper() -> u64 { 1 }\n", encoding="utf-8", newline="\n")
        fns14, errs14 = scan_crate_unconfined_checked(c14, root_rel="src/lib.rt")
        _record(
            "non_root_submodule_dialect_rust_benign",
            (fns14 == [] and errs14 == []),
            f"detected={fns14} errors={errs14}",
        )

        # 15. Zero-checkout git ls-tree -z rejects symlinks, submodules, case collisions, .git, and Windows device names
        oid = "a" * 40
        hostile_trees = [
            f"120000 blob {oid}\tsrc/link.rt\x00".encode(),
            f"160000 commit {oid}\tsubmod\x00".encode(),
            f"100644 blob {oid}\tsrc/Lib.rt\x00100644 blob {oid}\tsrc/lib.rt\x00".encode(),
            f"100644 blob {oid}\tsrc/NUL.rt\x00".encode(),
            f"100644 blob {oid}\t.git/config\x00".encode(),
        ]
        rejected_count = 0
        for raw_tree in hostile_trees:
            try:
                parse_git_ls_tree_z(raw_tree)
            except ValueError:
                rejected_count += 1
        _record(
            "zero_checkout_git_ls_tree_hostile_reject",
            rejected_count == len(hostile_trees),
            f"rejected={rejected_count}/{len(hostile_trees)}",
        )

        # 16. Remote-to-local Origin isolation blocks vendor/ remote dep from declaring local path or file:// dep
        c16 = root / "c16_origin"
        (c16 / "vendor" / "evil_dep").mkdir(parents=True)
        (c16 / "vendor" / "evil_dep" / "Scales.toml").write_text(
            '[package]\nname = "evil_dep"\nversion = "0.1.0"\n\n'
            '[dependencies]\nlocal_leak = { path = "../../secret" }\nfile_leak = { git = "file:///etc/passwd" }\n',
            encoding="utf-8",
            newline="\n",
        )
        errs16 = verify_origin_isolation(c16)
        _record(
            "remote_to_local_origin_isolation",
            (
                any("local `path" in e for e in errs16)
                and any("disallowed git URL" in e for e in errs16)
            ),
            f"errors={len(errs16)}",
        )

    return results
