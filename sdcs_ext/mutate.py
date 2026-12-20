"""Layer B: Formal Contract Mutation Testing (operator swaps + whole-body cheats + old-proof pruning + PR tiers)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from runner.cli import build_backend_cmd, safe_purge_cache, validate_cache_target
from runner.os_layer import (
    _is_symlink_or_junction,
    detect_backend,
    resolve_system_binary,
)
from runner.workspace_intel import _strip_and_inspect_rt_source

MAX_PROOF_PRUNE_BYTES = 2 * 1024 * 1024
MAX_ECHO_PARAMS = 4

# Tuple: (rule_name, regex_pattern, replacement)
MUTATION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("flip_lt_to_le", re.compile(r" < "), " <= "),
    ("flip_le_to_lt", re.compile(r" <= "), " < "),
    ("flip_gt_to_ge", re.compile(r" > "), " >= "),
    ("flip_ge_to_gt", re.compile(r" >= "), " > "),
    ("flip_eq_to_ne", re.compile(r" == "), " != "),
    ("flip_ne_to_eq", re.compile(r" != "), " == "),
    ("flip_add_to_sub", re.compile(r" \+ "), " - "),
    ("flip_sub_to_add", re.compile(r" - "), " + "),
    ("flip_floor_to_ceil", re.compile(r"\bfloor\b"), "ceil"),
    ("flip_ceil_to_floor", re.compile(r"\bceil\b"), "floor"),
]

SPEC_CLAUSE_HEAD_RE = re.compile(
    r"\b(requires|ensures|always|spec|ghost|total_if|panics_only_if|canceled)"
    r"(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\{"
)
_NON_CLAUSE_PREFIX_RE = re.compile(r"(?:\b(?:if|while|match|return|let)\s*|(?:&&|\|\||!|=|\(|,|:)\s*)$")
FN_DEF_RE = re.compile(
    r"(?P<pub>\bpub(?:\s*\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*\bfn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)
INT_TYPES = frozenset({"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"})
# Matches `abbrev pub NAME`, `pub abbrev NAME`, `pub NAME`, or bare `NAME` at indent 0 (never capturing `pub` as NAME)
ANTT_DECL_START_RE = re.compile(
    r"^(?:(?:abbrev|data|record|instance|unfoldable|lemma|pattern)\s+pub\s+|"
    r"pub\s+(?:(?:abbrev|data|record|instance|unfoldable|lemma|pattern)\s+)?|"
    r"(?:abbrev|data|record|instance|unfoldable|lemma|pattern)\s+)?"
    r"([A-Za-z_][A-Za-z0-9_?'\-]*)(?=$|\s|:|\(|\[|\{|=)"
)


@dataclass
class FunctionBodySpan:
    name: str
    is_public: bool
    params: list[tuple[str, str]]
    return_type: str
    header_start: int
    body_open: int
    body_close: int
    line_no: int
    visibility: str = ""
    params_raw: str = ""
    receiver: str = ""
    generics_raw: str = ""


@dataclass
class Mutant:
    mutant_id: str
    rule: str
    line_no: int
    original_line: str
    mutated_line: str
    span_start: int
    span_end: int
    replacement: str
    fn_name: str = ""
    tier: str = "BOUNDARY_SWAP"  # CRITICAL_CHEAT | BOUNDARY_SWAP | HELPER_MUTATION
    is_whole_body: bool = False
    is_public: bool = True


@dataclass
class MutationResult:
    mutant_id: str
    rule: str
    line_no: int
    status: str  # SURVIVED | KILLED | INCONCLUSIVE_LIMIT | INVALID_MUTANT | BASELINE_FAILED
    exit_code: int
    fn_name: str = ""
    tier: str = "BOUNDARY_SWAP"
    pruned_old_proofs: bool = False


def apply_mutant(norm_source: str, mutant: Mutant) -> str:
    """Materialize a mutated source string lazily from compact (span_start, span_end, replacement)."""
    return norm_source[: mutant.span_start] + mutant.replacement + norm_source[mutant.span_end :]


def classify_antt_exit_code(exit_code: int | None) -> str:
    """Map AnTT exit codes (skills/antt/SKILL.md:35) honestly into 4 distinct statuses."""
    if exit_code is None or exit_code == 3:
        return "INCONCLUSIVE_LIMIT"
    if exit_code == 0:
        return "SURVIVED"
    if exit_code == 1:
        return "KILLED"
    return "INVALID_MUTANT"


def _mask_comments_strings_and_spec_blocks(source: str) -> list[str]:
    """Replace comments, string/char literals, and requires/ensures/always/spec/ghost brace blocks with exact-length spaces."""
    cleaned, _ = _strip_and_inspect_rt_source(source, source_label="<mutate>")
    chars = list(cleaned)
    n = len(chars)
    pos = 0
    while pos < n:
        m = SPEC_CLAUSE_HEAD_RE.search(cleaned, pos)
        if not m:
            break
        if m.group(1) in ("canceled", "ghost", "total_if", "panics_only_if") and _NON_CLAUSE_PREFIX_RE.search(
            cleaned[max(0, m.start() - 24) : m.start()]
        ):
            pos = m.end()
            continue
        brace_open = m.end() - 1
        depth = 1
        k = brace_open + 1
        while k < n and depth > 0:
            if cleaned[k] == "{":
                depth += 1
            elif cleaned[k] == "}":
                depth -= 1
            k += 1
        for idx in range(m.start(), k):
            if chars[idx] != "\n":
                chars[idx] = " "
        pos = k
    return "".join(chars).split("\n")


def _extract_receiver_and_params(params_text: str) -> tuple[str, list[tuple[str, str]]]:
    """Split top-level parameter list preserving any leading `self`/`&self`/`&mut self` receiver separately from typed params."""
    out: list[tuple[str, str]] = []
    receiver = ""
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
    for idx, p in enumerate(parts):
        s = re.sub(r"\s+", " ", p.strip())
        if not s:
            continue
        if idx == 0 and re.match(r"^(?:&\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s+)?(?:mut\s+)?|mut\s+)?self(?:\s*:\s*.+)?$", s):
            receiver = s
            continue
        if ":" not in s:
            continue
        lhs, rhs = s.split(":", 1)
        m_nm = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", lhs.strip())
        if m_nm and m_nm.group(1) not in ("mut", "ref", "self"):
            out.append((m_nm.group(1), re.sub(r"\s+", " ", rhs.strip())))
    return receiver, out


def _extract_fn_bodies(norm_source: str) -> list[FunctionBodySpan]:
    """Extract function bodies cleanly while skipping generics, where-clauses, and contract blocks."""
    cleaned, _ = _strip_and_inspect_rt_source(norm_source, source_label="<mutate>")
    n = len(cleaned)
    spans: list[FunctionBodySpan] = []

    def _skip_ws(pos: int) -> int:
        while pos < n and cleaned[pos].isspace():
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

    for m in FN_DEF_RE.finditer(cleaned):
        fn_name = m.group("name")
        raw_pub = (m.group("pub") or "").strip()
        vis = re.sub(r"\s+", "", raw_pub) if raw_pub else ""
        is_pub = vis == "pub"
        pos = _skip_ws(m.end())
        generics_raw = ""
        if pos < n and cleaned[pos] == "<":
            g_start = pos
            gdepth = 1
            pos += 1
            while pos < n and gdepth > 0:
                if cleaned[pos] == "-" and pos + 1 < n and cleaned[pos + 1] == ">":
                    pos += 2
                    continue
                if cleaned[pos] == "<":
                    gdepth += 1
                elif cleaned[pos] == ">":
                    gdepth -= 1
                pos += 1
            generics_raw = norm_source[g_start:pos]
            pos = _skip_ws(pos)
        if pos >= n or cleaned[pos] != "(":
            continue
        p_end = _skip_balanced(pos, "(", ")")
        params_text = norm_source[pos + 1 : p_end - 1]
        pos = _skip_ws(p_end)

        ret_type = "()"
        if pos + 1 < n and cleaned[pos : pos + 2] == "->":
            pos = _skip_ws(pos + 2)
            ret_start = pos
            bdepth = 0
            while pos < n:
                ch = cleaned[pos]
                if ch in "(<[":
                    bdepth += 1
                elif ch in ")>]":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0:
                    if ch in ("{", ";"):
                        break
                    prev_ok = pos == 0 or not (cleaned[pos - 1].isalnum() or cleaned[pos - 1] == "_")
                    if prev_ok and re.match(r"(?:requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost|where)\b", cleaned[pos:]):
                        break
                pos += 1
            ret_type = re.sub(r"\s+", " ", norm_source[ret_start:pos].strip()) or "()"

        # Advance past where-clauses and contract blocks until function body `{` or `;`
        while pos < n:
            pos = _skip_ws(pos)
            if pos >= n:
                break
            if cleaned[pos] == ";":
                pos = -1
                break
            cm = SPEC_CLAUSE_HEAD_RE.match(cleaned, pos)
            if cm:
                pos = _skip_balanced(cm.end() - 1, "{", "}")
                continue
            if cleaned[pos] == "{":
                break
            pos += 1
        if pos < 0 or pos >= n or cleaned[pos] != "{":
            continue
        body_open = pos
        body_close = _skip_balanced(body_open, "{", "}")
        if body_close <= body_open or cleaned[body_close - 1] != "}":
            continue
        line_no = norm_source.count("\n", 0, m.start()) + 1
        recv, parsed_params = _extract_receiver_and_params(params_text)
        spans.append(
            FunctionBodySpan(
                name=fn_name,
                is_public=is_pub,
                params=parsed_params,
                return_type=ret_type,
                header_start=m.start(),
                body_open=body_open,
                body_close=body_close,
                line_no=line_no,
                visibility=vis,
                params_raw=params_text.strip(),
                receiver=recv,
                generics_raw=generics_raw,
            )
        )
    return spans


def _parse_result_ok_type(ret_type: str) -> str | None:
    """If ret_type is `Result<OkT, ErrT>`, return `OkT` cleanly handling nested angle brackets."""
    s = ret_type.strip()
    if not (s.startswith("Result<") and s.endswith(">")):
        return None
    inner = s[len("Result<") : -1]
    depth = 0
    for idx, ch in enumerate(inner):
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            return inner[:idx].strip()
    return None


def _whole_body_replacements_for_fn(fn: FunctionBodySpan) -> list[tuple[str, str]]:
    """Synthesize return-type-aware degenerate cheat bodies (0, 1, false, None, Vec::new(), Result::Ok, echo all matching params, fill(0))."""
    rt = fn.return_type.strip()
    cheats: list[tuple[str, str]] = []
    if rt in INT_TYPES:
        cheats.append(("whole_body_const_zero", "{ 0 }"))
        cheats.append(("whole_body_const_one", "{ 1 }"))
    elif rt == "bool":
        cheats.append(("whole_body_const_false", "{ false }"))
        cheats.append(("whole_body_const_true", "{ true }"))
    elif rt.startswith("Option<") and rt.endswith(">"):
        cheats.append(("whole_body_none", "{ None }"))
    elif rt.startswith("Vec<") and rt.endswith(">"):
        cheats.append(("whole_body_empty_vec", "{ Vec::new() }"))
    elif rt.startswith("Result<") and rt.endswith(">"):
        ok_t = _parse_result_ok_type(rt)
        if ok_t == "()":
            cheats.append(("whole_body_ok_unit", "{ Ok(()) }"))
        elif ok_t in INT_TYPES:
            cheats.append(("whole_body_ok_zero", "{ Ok(0) }"))
            cheats.append(("whole_body_ok_one", "{ Ok(1) }"))
        elif ok_t == "bool":
            cheats.append(("whole_body_ok_false", "{ Ok(false) }"))
    elif rt in ("", "()"):
        for pname, ptype in fn.params:
            compact_t = ptype.replace(" ", "")
            if compact_t in ("&mut[u8]", "&mutVec<u8>"):
                cheats.append((f"whole_body_fill_zero_{pname}", f"{{ {pname}.fill(0); }}"))
                break
        cheats.append(("whole_body_noop", "{}"))

    # Echo EVERY matching-type parameter (up to MAX_ECHO_PARAMS) to catch weak disjunction specs like `clamp` (`{ lo }` / `{ hi }`)
    if rt and rt != "()":
        echoed = 0
        for pname, ptype in fn.params:
            if ptype.strip() == rt:
                cheats.append((f"whole_body_echo_{pname}", f"{{ {pname} }}"))
                echoed += 1
                if echoed >= MAX_ECHO_PARAMS:
                    break
    return cheats


def generate_whole_body_mutants(source: str, start_idx: int = 0) -> list[Mutant]:
    """Generate compact whole-body degenerate cheat mutants (O(1) memory per mutant via byte spans)."""
    norm_source = source.replace("\r\n", "\n").replace("\r", "\n")
    if norm_source and not norm_source.endswith("\n"):
        norm_source += "\n"
    mutants: list[Mutant] = []
    idx = start_idx
    for fn in _extract_fn_bodies(norm_source):
        orig_body = norm_source[fn.body_open : fn.body_close]
        orig_compact = re.sub(r"\s+", " ", orig_body).strip()
        tier = "CRITICAL_CHEAT" if fn.is_public else "HELPER_MUTATION"
        for rule_name, cheat_body in _whole_body_replacements_for_fn(fn):
            if re.sub(r"\s+", " ", cheat_body).strip() == orig_compact:
                continue
            idx += 1
            mutants.append(
                Mutant(
                    mutant_id=f"M{idx:03d}",
                    rule=rule_name,
                    line_no=fn.line_no,
                    original_line=orig_compact[:120],
                    mutated_line=cheat_body,
                    span_start=fn.body_open,
                    span_end=fn.body_close,
                    replacement=cheat_body,
                    fn_name=fn.name,
                    tier=tier,
                    is_whole_body=True,
                    is_public=fn.is_public,
                )
            )
    return mutants


def generate_mutants(source: str, *, include_whole_body: bool = False) -> list[Mutant]:
    """Generate targeted .rt body mutations (and optional whole-body cheats) with O(1) span storage per mutant."""
    norm_source = source.replace("\r\n", "\n").replace("\r", "\n")
    if norm_source and not norm_source.endswith("\n"):
        norm_source += "\n"
    lines = norm_source.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    masked_lines = _mask_comments_strings_and_spec_blocks(norm_source)
    fn_bodies = _extract_fn_bodies(norm_source)

    line_offsets: list[int] = []
    off = 0
    for ln in lines:
        line_offsets.append(off)
        off += len(ln) + 1

    def _owner_for_offset(pos: int) -> tuple[str, bool]:
        # Pick the innermost (smallest span) function body containing `pos`
        best: FunctionBodySpan | None = None
        for fn in fn_bodies:
            if fn.body_open <= pos < fn.body_close and (
                best is None or (fn.body_close - fn.body_open) < (best.body_close - best.body_open)
            ):
                best = fn
        if best is not None:
            return best.name, best.is_public
        return "", True

    mutants: list[Mutant] = []
    idx = 0
    if include_whole_body:
        wb = generate_whole_body_mutants(norm_source, start_idx=0)
        mutants.extend(wb)
        idx = len(wb)

    for i, line in enumerate(lines):
        code_masked = masked_lines[i] if i < len(masked_lines) else ""
        if not code_masked.strip():
            continue

        for rule_name, pattern, new in MUTATION_RULES:
            m = pattern.search(code_masked)
            if m is not None:
                idx += 1
                abs_start = line_offsets[i] + m.start()
                abs_end = line_offsets[i] + m.end()
                owner_name, owner_pub = _owner_for_offset(abs_start)
                tier = "BOUNDARY_SWAP" if owner_pub else "HELPER_MUTATION"
                mutated_line = line[: m.start()] + new + line[m.end() :]
                mutants.append(
                    Mutant(
                        mutant_id=f"M{idx:03d}",
                        rule=rule_name,
                        line_no=i + 1,
                        original_line=line,
                        mutated_line=mutated_line,
                        span_start=abs_start,
                        span_end=abs_end,
                        replacement=new,
                        fn_name=owner_name,
                        tier=tier,
                        is_whole_body=False,
                        is_public=owner_pub,
                    )
                )
    return mutants


def _brace_delta_outside_comments(line: str) -> int:
    code = line.split("--", 1)[0]
    return code.count("{") - code.count("}")


ANTT_FROM_USE_RE = re.compile(r"^(?P<head>(?:pub\s+)?from\s+.+?\buse\b)(?P<tail>.*)$")


def prune_stale_fn_proof_text(antt_text: str, fn_name: str) -> tuple[str, int]:
    """Strip top-level proof blocks AND matching `from ... use` / `pub from ... use` entries for `fn_name` (`<fn>` or `<fn>-*`)."""
    if not fn_name:
        return antt_text, 0
    lines = antt_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    removed = 0
    i = 0
    n = len(lines)
    hyphen_prefix = f"{fn_name}-"

    def _matches_fn(sym: str) -> bool:
        return sym == fn_name or sym.startswith(hyphen_prefix)

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        # Handle single-line and multi-line `from ... use ...` / `pub from ... use ...` blocks cleanly
        if indent == 0 and stripped:
            um = ANTT_FROM_USE_RE.match(stripped)
            if um:
                head = um.group("head")
                tail_parts = [um.group("tail").split("--", 1)[0]]
                j = i + 1
                while j < n:
                    nxt = lines[j]
                    nxt_strip = nxt.strip()
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_strip and nxt_indent > 0 and not nxt_strip.startswith("--"):
                        tail_parts.append(nxt_strip.split("--", 1)[0])
                        j += 1
                        continue
                    break
                joined_items = " ".join(p.strip() for p in tail_parts if p.strip())
                raw_items = [seg.strip() for seg in joined_items.split(",") if seg.strip()]
                kept_items: list[str] = []
                dropped_here = 0
                for item in raw_items:
                    base_sym = item.split()[0]
                    if _matches_fn(base_sym):
                        dropped_here += 1
                    else:
                        kept_items.append(item)
                if dropped_here > 0:
                    removed += dropped_here
                    if kept_items:
                        if j == i + 1:
                            out.append(f"{head} {', '.join(kept_items)}")
                        else:
                            out.append(head)
                            for k_idx, k_item in enumerate(kept_items):
                                comma = "," if k_idx + 1 < len(kept_items) else ""
                                out.append(f"    {k_item}{comma}")
                    i = j
                    continue
                out.extend(lines[i:j])
                i = j
                continue

        is_target_decl = False
        if indent == 0 and stripped and not stripped.startswith(("--", "from ", "pub from ", "mod ", "open ")):
            m = ANTT_DECL_START_RE.match(stripped)
            if m:
                decl_name = m.group(1)
                if _matches_fn(decl_name):
                    is_target_decl = True
        if is_target_decl:
            removed += 1
            brace_depth = max(0, _brace_delta_outside_comments(raw))
            i += 1
            while i < n:
                nxt = lines[i]
                nxt_strip = nxt.strip()
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if brace_depth > 0:
                    brace_depth = max(0, brace_depth + _brace_delta_outside_comments(nxt))
                    i += 1
                    continue
                if nxt_strip and nxt_indent == 0:
                    break
                brace_depth = max(0, brace_depth + _brace_delta_outside_comments(nxt))
                i += 1
            continue
        out.append(raw)
        i += 1
    return "\n".join(out), removed


def _find_crate_proofs_dir(snap_root: Path, snap_source: Path) -> Path | None:
    """Locate the owning crate's `proofs/` directory starting from snap_source up to snap_root."""
    snap_res = snap_root.resolve()
    cur = snap_source.resolve().parent
    while True:
        cand = cur / "proofs"
        if cand.is_dir() and not _is_symlink_or_junction(cand):
            return cand
        if (cur / "Scales.toml").is_file() or cur == snap_res or cur.parent == cur:
            break
        cur = cur.parent
    fallback = snap_root / "proofs"
    if fallback.is_dir() and not _is_symlink_or_junction(fallback):
        return fallback
    return None


def _prune_fn_proofs_in_snapshot(snap_root: Path, snap_source: Path, fn_name: str) -> dict[Path, bytes]:
    """Prune stale old-body proof blocks for `fn_name` in the owning crate's proofs/*.antt (excluding Impls.antt)."""
    backups: dict[Path, bytes] = {}
    if not fn_name:
        return backups
    proofs_dir = _find_crate_proofs_dir(snap_root, snap_source)
    if proofs_dir is None:
        return backups
    for dirpath, dirnames, filenames in os.walk(str(proofs_dir), topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not _is_symlink_or_junction(dp / d))
        for fname in sorted(filenames):
            if not fname.endswith(".antt") or fname == "Impls.antt":
                continue
            pfile = dp / fname
            if _is_symlink_or_junction(pfile) or not pfile.is_file():
                continue
            if pfile.stat().st_size > MAX_PROOF_PRUNE_BYTES:
                continue
            orig_bytes = pfile.read_bytes()
            try:
                orig_text = orig_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue
            pruned_text, removed = prune_stale_fn_proof_text(orig_text, fn_name)
            if removed > 0:
                backups[pfile] = orig_bytes
                pfile.write_text(pruned_text, encoding="utf-8", newline="\n")
    return backups


def format_mutation_pr_table(
    results: list[MutationResult],
    *,
    layer_a_findings: list[str] | None = None,
) -> str:
    """Format danger-tiered PR summary separating CRITICAL_CHEAT from BOUNDARY_SWAP and HELPER_MUTATION (escapes `@`)."""

    def _esc(val: str) -> str:
        return val.replace("@", "&#64;").replace("|", "\\|")

    survivors = [r for r in results if r.status == "SURVIVED"]
    killed = [r for r in results if r.status == "KILLED"]
    baseline_failed = [r for r in results if r.status == "BASELINE_FAILED"]
    inconclusive = [r for r in results if r.status not in ("SURVIVED", "KILLED", "BASELINE_FAILED")]
    la = list(layer_a_findings or [])

    lines = [
        "### Scales Formal Mutation Summary",
        f"- Total: **{len(results)}** | Killed: **{len(killed)}** | Survived: **{len(survivors)}** | Other: **{len(inconclusive) + len(baseline_failed)}** | Layer A findings: **{len(la)}**",
    ]
    if baseline_failed:
        lines.append(f"- Result: **FAIL (BASELINE_FAILED)** (unmutated baseline exited {baseline_failed[0].exit_code})")
    elif survivors:
        lines.append(f"- Result: **FAIL** ({len(survivors)} surviving mutant(s))")
    elif la:
        lines.append(f"- Result: **FAIL (LAYER_A)** ({len(la)} static contract finding(s))")
    elif results and (inconclusive or len(killed) == 0):
        lines.append(f"- Result: **INCONCLUSIVE** (0 killed or {len(inconclusive)} inconclusive/invalid mutant(s))")
    else:
        lines.append("- Result: **PASS** (0 surviving mutants, 0 Layer A findings)")

    if la:
        lines.append("")
        lines.append("#### Layer A Static Findings")
        for item in la:
            lines.append(f"- {_esc(item)}")

    if not survivors:
        return "\n".join(lines)

    tier_order = [
        ("CRITICAL_CHEAT", "Critical Public Whole-Body Cheats"),
        ("BOUNDARY_SWAP", "Boundary & Operator Swaps"),
        ("HELPER_MUTATION", "Internal Helper Mutations"),
    ]
    for tier_key, title in tier_order:
        tier_rows = [r for r in survivors if r.tier == tier_key]
        if not tier_rows:
            continue
        lines.append("")
        lines.append(f"#### {title} ({len(tier_rows)} survived)")
        lines.append("| Mutant | Function | Rule | Line | Notes |")
        lines.append("| :--- | :--- | :--- | ---: | :--- |")
        for r in tier_rows:
            note = "SURVIVED after stale old-body proof pruning" if r.pruned_old_proofs else "SURVIVED"
            lines.append(
                f"| `{_esc(r.mutant_id)}` | `{_esc(r.fn_name or '<module>')}` | `{_esc(r.rule)}` | {r.line_no} | {_esc(note)} |"
            )
    return "\n".join(lines)


def _default_exec(
    cmd: list[str],
    use_wsl: bool | None = None,
    timeout_s: int = 120,
    cwd: Path | None = None,
) -> int | None:
    full_cmd = build_backend_cmd(cmd, cwd=cwd, use_wsl=use_wsl)
    if full_cmd and full_cmd[0] in ("wsl", "docker"):
        full_cmd = [resolve_system_binary(full_cmd[0])] + full_cmd[1:]
    try:
        return subprocess.run(full_cmd, cwd=cwd, timeout=timeout_s, check=False).returncode
    except subprocess.TimeoutExpired:
        return None


def _find_snapshot_root(source_path: Path, workspace_root: Path | None) -> Path:
    if workspace_root is not None:
        return workspace_root.resolve()
    cur = source_path.resolve().parent
    for _ in range(5):
        if (cur / "Scales.toml").is_file():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return source_path.resolve().parent


def _copy_snapshot_tree(src_root: Path, dst_root: Path) -> None:
    skip_dirs = frozenset({".git", "build", "target", ".scales_cache", "node_modules", "__pycache__", ".venv"})
    src_str = str(src_root)
    for dirpath, dirnames, filenames in os.walk(src_str, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src_root)
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        is_top = dirpath == src_str
        kept: list[str] = []
        for d in sorted(dirnames):
            if d == ".git" or (is_top and (d in skip_dirs or d.startswith("bazel-"))):
                continue
            dp = Path(dirpath) / d
            if _is_symlink_or_junction(dp):
                continue
            kept.append(d)
        dirnames[:] = kept
        for fname in sorted(filenames):
            fp = Path(dirpath) / fname
            if _is_symlink_or_junction(fp) or not fp.is_file():
                continue
            shutil.copy2(fp, target_dir / fname)


def run_mutation_audit(
    source_path: Path,
    theorem_cmd: list[str],
    cache_target: str,
    exec_fn: Callable[[list[str]], int | None] | None = None,
    use_wsl: bool | None = None,
    *,
    workspace_root: Path | None = None,
    run_baseline: bool = True,
    include_whole_body: bool = False,
    prune_stale_proofs: bool = True,
) -> list[MutationResult]:
    """Run baseline + per-mutant theorem checks inside an isolated temp snapshot (with old-proof pruning for whole-body cheats)."""
    if not validate_cache_target(cache_target):
        raise ValueError(f"scales audit: unsafe mutation cache target rejected: {cache_target!r}")
    if _is_symlink_or_junction(source_path):
        raise ValueError(f"scales audit: refusing symlink mutation target: {source_path}")
    original_bytes = source_path.read_bytes()
    original_text = original_bytes.decode("utf-8")
    norm_source = original_text.replace("\r\n", "\n").replace("\r", "\n")
    if norm_source and not norm_source.endswith("\n"):
        norm_source += "\n"
    mutants = generate_mutants(norm_source, include_whole_body=include_whole_body)
    if not mutants:
        return []

    ws_root = _find_snapshot_root(source_path, workspace_root)
    try:
        rel_source = source_path.resolve().relative_to(ws_root)
    except ValueError as exc:
        raise ValueError(f"scales audit: --spec {source_path} is outside --workspace {ws_root}") from exc

    with tempfile.TemporaryDirectory(prefix="scales_mut_", ignore_cleanup_errors=True) as td:
        snap_root = Path(td)
        _copy_snapshot_tree(ws_root, snap_root)
        snap_source = snap_root / rel_source
        snap_source.parent.mkdir(parents=True, exist_ok=True)
        snap_source.write_bytes(original_bytes)

        orig_resolved = source_path.resolve()
        use_rel_for_container = exec_fn is None and (use_wsl is True or (use_wsl is None and detect_backend() != "native"))
        effective_cmd: list[str] = []
        for tok in theorem_cmd:
            p_tok = Path(tok)
            if p_tok.is_absolute():
                try:
                    if p_tok.resolve() == orig_resolved:
                        effective_cmd.append(rel_source.as_posix() if use_rel_for_container else str(snap_source))
                        continue
                except OSError:
                    pass
            effective_cmd.append(tok)
        runner = exec_fn or (lambda cmd: _default_exec(cmd, use_wsl=use_wsl, cwd=snap_root))

        if run_baseline:
            if not safe_purge_cache(cache_target, runner):
                raise RuntimeError(f"scales audit: symlink rejected or failed to purge mutation cache {cache_target!r}")
            base_rc = runner(effective_cmd)
            if base_rc != 0:
                return [
                    MutationResult(
                        mutant_id="BASELINE",
                        rule="baseline_check",
                        line_no=0,
                        status="BASELINE_FAILED",
                        exit_code=-1 if base_rc is None else base_rc,
                    )
                ]

        results: list[MutationResult] = []
        for m in mutants:
            snap_source.write_text(apply_mutant(norm_source, m), encoding="utf-8", newline="\n")
            if not safe_purge_cache(cache_target, runner):
                raise RuntimeError(f"scales audit: symlink rejected or failed to purge mutation cache {cache_target!r}")
            rc = runner(effective_cmd)
            status = classify_antt_exit_code(rc)
            pruned_hit = False

            # Automatic stale old-body proof pruning on whole-body cheat refusal so weak specs cannot hide behind brittle body proofs
            if m.is_whole_body and prune_stale_proofs and status == "KILLED" and m.fn_name:
                backups = _prune_fn_proofs_in_snapshot(snap_root, snap_source, m.fn_name)
                if backups:
                    try:
                        if not safe_purge_cache(cache_target, runner):
                            raise RuntimeError(
                                f"scales audit: symlink rejected or failed to purge mutation cache {cache_target!r}"
                            )
                        rc2 = runner(effective_cmd)
                        status2 = classify_antt_exit_code(rc2)
                        if status2 == "SURVIVED":
                            status = "SURVIVED"
                            rc = rc2
                            pruned_hit = True
                    finally:
                        for pfile, orig_b in backups.items():
                            pfile.write_bytes(orig_b)

            results.append(
                MutationResult(
                    mutant_id=m.mutant_id,
                    rule=m.rule,
                    line_no=m.line_no,
                    status=status,
                    exit_code=-1 if rc is None else rc,
                    fn_name=m.fn_name,
                    tier=m.tier,
                    pruned_old_proofs=pruned_hit,
                )
            )
    return results
