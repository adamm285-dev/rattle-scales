"""Prover-backed contract inclusion (`scales diff --prove`) and transitive AnTT spec meaning-drift detector."""

from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from runner.cli import build_backend_cmd
from runner.os_layer import (
    APP_NAME,
    _is_symlink_or_junction,
    resolve_system_binary,
    walk_workspace_files,
)
from runner.toolchain import resolve_toolchain_layout
from runner.workspace_intel import (
    _attr_enables_rust_dialect,
    _attr_marks_unconfined,
    _strip_and_inspect_rt_source,
    _strip_rt_comments_preserve_strings,
)
from sdcs_ext.mutate import _extract_fn_bodies

MAX_DIFF_FILE_BYTES = 2 * 1024 * 1024
CLAUSE_BLOCK_RE = re.compile(
    r"\b(requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost)"
    r"(?:\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?))?\s*\{"
)
OUTER_ATTR_RE = re.compile(r"#\s*\[([^\]]+)\]")
INNER_ATTR_RE = re.compile(r"#!\s*\[([^\]]+)\]")
IMPL_HEAD_RE = re.compile(r"\bimpl\b(?:\s*<[^>]*>)?\s+([^{;]+)\{")
MOD_HEAD_RE = re.compile(r"\b(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
ANTT_DEF_START_RE = re.compile(
    r"^(?:"
    r"(?:(?:abbrev|data|record|instance|unfoldable|axiom|pattern|lemma)\s+pub\s+|"
    r"pub\s+(?:(?:abbrev|data|record|instance|unfoldable|axiom|pattern|lemma)\s+)?|"
    r"(?:abbrev|data|record|instance|unfoldable|axiom|pattern|lemma)\s+)"
    r"([A-Za-z_][A-Za-z0-9_?'\-]*)(?=$|\s|:|\(|\[|\{|=)"
    r"|"
    r"([A-Za-z_][A-Za-z0-9_?'\-]*)(?=\s*(?:\{[^}]*\}\s*)*(?:\([^)]*\)\s*)*(?:[A-Za-z_][A-Za-z0-9_?'\-]*\s*)*(?::|=))"
    r")"
)
ANTT_SYM_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_'\?])[A-Za-z_][A-Za-z0-9_\-']*[\?']?(?![A-Za-z0-9_'\?])")
ANTT_KEYWORDS = frozenset(
    {"abbrev", "pub", "data", "record", "instance", "unfoldable", "axiom", "pattern", "lemma", "from", "use", "where", "mod", "open", "import"}
)
KNOWN_ARGS_RE = re.compile(r"(known\.args\.[A-Za-z0-9_.]+\s*(?:=|≡|==|:)\s*[^\n,;]+)")
COUNTEREXAMPLE_LINE_RE = re.compile(r"(?i)\bcounterexample\s*:\s*(.+)")


@dataclass(frozen=True)
class FunctionContract:
    name: str
    call_name: str
    is_public: bool
    is_total: bool
    is_unconfined: bool
    params: tuple[tuple[str, str], ...]
    params_raw: str
    return_type: str
    requires_clauses: tuple[str, ...]
    ensures_clauses: tuple[str, ...]
    always_clauses: tuple[str, ...]
    spec_clauses: tuple[str, ...]
    line_no: int
    visibility: str = ""
    receiver: str = ""
    impl_owner: str | None = None
    is_never_panics: bool = False
    mod_path: tuple[str, ...] = ()
    is_nested_scope: bool = False
    extra_clauses: tuple[str, ...] = ()
    generics_raw: str = ""


@dataclass
class TransitiveSpecDrift:
    fn_name: str
    symbol_chain: list[str]
    changed_symbol: str
    old_sha256: str
    new_sha256: str
    spec_file: str


@dataclass
class ContractDiffEntry:
    fn_name: str
    change_kind: str  # ADDED | REMOVED | UNCHANGED | EFFECT_ESCALATION | VISIBILITY_REDUCED | CONTRACT_CHANGED | TRANSITIVE_SPEC_DRIFT
    verdict: str  # UNCHANGED | REWORDED | VERIFIED_COUNTEREXAMPLE | UNPROVED_REFINEMENT | INCONCLUSIVE_LIMIT | CHECK_ERROR | CONJECTURAL | EFFECT_ESCALATION | VISIBILITY_REDUCED | TRANSITIVE_SPEC_DRIFT
    old_requires: list[str] = field(default_factory=list)
    new_requires: list[str] = field(default_factory=list)
    old_ensures: list[str] = field(default_factory=list)
    new_ensures: list[str] = field(default_factory=list)
    witnesses: list[str] = field(default_factory=list)
    transitive_drifts: list[dict[str, object]] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _normalize_clause_text(raw: str) -> str:
    stripped = _strip_rt_comments_preserve_strings(raw.replace("\r\n", "\n"))
    return re.sub(r"\s+", " ", stripped.strip())


def _extract_attr_flags(attr_body: str) -> set[str]:
    flags: set[str] = set()
    compact = re.sub(r"\s+", "", attr_body)
    if _attr_marks_unconfined(attr_body):
        flags.add("unconfined")
    if _attr_enables_rust_dialect(attr_body):
        flags.add("dialect(Rust)")
    if compact == "total" or compact.endswith("::total"):
        flags.add("total")
    elif compact == "never_panics" or compact.endswith("::never_panics"):
        flags.add("never_panics")
    elif compact.startswith("cfg_attr("):
        if re.search(r"(?:,|\s)(?:[A-Za-z0-9_:]+::)?total\b", attr_body):
            flags.add("total")
        if re.search(r"(?:,|\s)(?:[A-Za-z0-9_:]+::)?never_panics\b", attr_body):
            flags.add("never_panics")
    return flags


def _extract_file_inner_attrs(cleaned: str) -> set[str]:
    attrs: set[str] = set()
    for m in INNER_ATTR_RE.finditer(cleaned):
        attrs.update(_extract_attr_flags(m.group(1)))
    return attrs


def _find_attr_boundary(cleaned: str, header_start: int) -> int:
    """Stop attribute lookback at nearest preceding `;`, `{`, or `}` so preceding trait/extern/nested items never bleed."""
    i = header_start - 1
    while i >= 0:
        if cleaned[i] in ";{}":
            return i + 1
        i -= 1
    return 0


def _extract_impl_ranges(cleaned: str) -> list[tuple[str, int, int]]:
    """Find `(impl_target_label, open_brace, close_brace)` ranges so same-named methods in distinct impls do not collide."""
    n = len(cleaned)
    ranges: list[tuple[str, int, int]] = []
    for m in IMPL_HEAD_RE.finditer(cleaned):
        b_open = m.end() - 1
        depth = 1
        k = b_open + 1
        while k < n and depth > 0:
            if cleaned[k] == "{":
                depth += 1
            elif cleaned[k] == "}":
                depth -= 1
            k += 1
        head_clean = re.sub(r"\s+", " ", m.group(1).strip())
        if " for " in head_clean:
            head_clean = head_clean.split(" for ", 1)[1].strip()
        head_label = head_clean.split("<", 1)[0].split(" where ", 1)[0].strip() or "impl"
        ranges.append((head_label, b_open, k))
    return ranges


def _extract_mod_ranges(cleaned: str) -> list[tuple[str, int, int]]:
    """Find `(mod_name, open_brace, close_brace)` ranges for inline `mod m { ... }` blocks."""
    n = len(cleaned)
    ranges: list[tuple[str, int, int]] = []
    for m in MOD_HEAD_RE.finditer(cleaned):
        b_open = m.end() - 1
        depth = 1
        k = b_open + 1
        while k < n and depth > 0:
            if cleaned[k] == "{":
                depth += 1
            elif cleaned[k] == "}":
                depth -= 1
            k += 1
        ranges.append((m.group(1), b_open, k))
    return ranges


def extract_function_contracts(source: str) -> dict[str, FunctionContract]:
    """Extract normalized requires/ensures/always/spec clauses, purity, visibility, module/impl scopes."""
    norm = source.replace("\r\n", "\n").replace("\r", "\n")
    cleaned, _ = _strip_and_inspect_rt_source(norm, source_label="<contract_diff>")
    file_attrs = _extract_file_inner_attrs(cleaned)
    impl_ranges = _extract_impl_ranges(cleaned)
    mod_ranges = _extract_mod_ranges(cleaned)
    bodies = _extract_fn_bodies(norm)
    n = len(cleaned)
    # Precompute brace depth before each character offset to detect functions nested inside non-impl/non-mod blocks
    brace_depth = [0] * (n + 1)
    cur_d = 0
    for idx, ch in enumerate(cleaned):
        brace_depth[idx] = cur_d
        if ch == "{":
            cur_d += 1
        elif ch == "}":
            cur_d = max(0, cur_d - 1)
    brace_depth[n] = cur_d
    contracts: dict[str, FunctionContract] = {}

    def _enclosing_impl(offset: int) -> str | None:
        best: tuple[str, int] | None = None
        for label, s, e in impl_ranges:
            if s < offset < e:
                span_len = e - s
                if best is None or span_len < best[1]:
                    best = (label, span_len)
        return best[0] if best is not None else None

    def _enclosing_mods(offset: int) -> tuple[str, ...]:
        hits = [(s, label) for label, s, e in mod_ranges if s < offset < e]
        hits.sort(key=lambda item: item[0])
        return tuple(label for _, label in hits)

    for fb in bodies:
        attr_start = _find_attr_boundary(cleaned, fb.header_start)
        prefix = cleaned[attr_start : fb.header_start]
        fn_attr_flags: set[str] = set()
        for om in OUTER_ATTR_RE.finditer(prefix):
            fn_attr_flags.update(_extract_attr_flags(om.group(1)))
        is_total = ("total" in file_attrs) or ("total" in fn_attr_flags)
        is_never_panics = ("never_panics" in file_attrs) or ("never_panics" in fn_attr_flags)
        is_unconfined = (
            ("unconfined" in file_attrs)
            or ("dialect(Rust)" in file_attrs)
            or ("unconfined" in fn_attr_flags)
            or ("dialect(Rust)" in fn_attr_flags)
        )
        params_raw = fb.params_raw

        header_segment_clean = cleaned[fb.header_start : fb.body_open]
        header_segment_raw = norm[fb.header_start : fb.body_open]
        reqs: list[str] = []
        enss: list[str] = []
        always_list: list[str] = []
        spec_list: list[str] = []
        extra_list: list[str] = []
        pos = 0
        seg_n = len(header_segment_clean)
        while pos < seg_n:
            cm = CLAUSE_BLOCK_RE.search(header_segment_clean, pos)
            if not cm:
                break
            kind = cm.group(1)
            qual = re.sub(r"\s+", " ", (cm.group(2) or "").strip())
            b_open = cm.end() - 1
            depth = 1
            k = b_open + 1
            while k < seg_n and depth > 0:
                if header_segment_clean[k] == "{":
                    depth += 1
                elif header_segment_clean[k] == "}":
                    depth -= 1
                k += 1
            raw_body = header_segment_raw[b_open + 1 : k - 1]
            norm_body = _normalize_clause_text(raw_body)
            labeled = f"{qual}: {norm_body}" if qual else norm_body
            if kind == "requires":
                reqs.append(labeled)
            elif kind == "ensures":
                enss.append(labeled)
            elif kind == "always":
                always_list.append(labeled)
            elif kind == "spec":
                spec_list.append(labeled)
            else:
                extra_list.append(f"{kind} {qual}: {norm_body}" if qual else f"{kind}: {norm_body}")
            pos = k

        impl_owner = _enclosing_impl(fb.header_start)
        mod_path = _enclosing_mods(fb.header_start)
        enclosing_impl_count = sum(1 for _, s, e in impl_ranges if s < fb.header_start < e)
        is_nested_scope = brace_depth[fb.header_start] > (enclosing_impl_count + len(mod_path))
        key_parts: list[str] = list(mod_path)
        if impl_owner:
            key_parts.append(impl_owner)
        key_parts.append(fb.name)
        base_key = "::".join(key_parts)
        key = base_key
        dup_n = 2
        while key in contracts:
            key = f"{base_key}#{dup_n}"
            dup_n += 1

        contracts[key] = FunctionContract(
            name=key,
            call_name=fb.name,
            is_public=fb.is_public,
            is_total=is_total,
            is_unconfined=is_unconfined,
            params=tuple(fb.params),
            params_raw=params_raw,
            return_type=fb.return_type,
            requires_clauses=tuple(reqs),
            ensures_clauses=tuple(enss),
            always_clauses=tuple(always_list),
            spec_clauses=tuple(spec_list),
            line_no=fb.line_no,
            visibility=fb.visibility,
            receiver=fb.receiver,
            impl_owner=impl_owner,
            is_never_panics=is_never_panics,
            mod_path=mod_path,
            is_nested_scope=is_nested_scope,
            extra_clauses=tuple(extra_list),
            generics_raw=re.sub(r"\s+", " ", fb.generics_raw.strip()),
        )
    return contracts


def scrape_solver_witnesses(log_text: str) -> list[str]:
    """Extract solver `known.args.*` assignments and explicit `counterexample:` witness lines from Rattle/AnTT output."""
    witnesses: list[str] = []
    seen: set[str] = set()
    for line in log_text.replace("\r\n", "\n").split("\n"):
        for m in KNOWN_ARGS_RE.finditer(line):
            item = m.group(1).strip()
            if item not in seen:
                seen.add(item)
                witnesses.append(item)
        cm = COUNTEREXAMPLE_LINE_RE.search(line)
        if cm:
            item = cm.group(1).strip()
            if item and item not in seen:
                seen.add(item)
                witnesses.append(item)
    return witnesses


def synthesize_inclusion_wrapper(old_fn: FunctionContract, new_fn: FunctionContract, new_full_source: str) -> str:
    """Build a wrapper with old_fn's requires/ensures/always/spec calling new_fn (properly scoped for impl methods)."""
    arg_names = ", ".join(p_name for p_name, _ in old_fn.params)
    ret_part = f" -> {old_fn.return_type}" if old_fn.return_type and old_fn.return_type != "()" else ""
    attr_lines: list[str] = []
    if old_fn.is_total:
        attr_lines.append("#[total]")
    if old_fn.is_never_panics:
        attr_lines.append("#[never_panics]")
    if old_fn.is_unconfined and not old_fn.is_total:
        attr_lines.append("#[unconfined]")
    clause_lines: list[str] = []

    def _emit_clauses(kind: str, items: tuple[str, ...]) -> None:
        for item in items:
            m_q = re.match(r"^([A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?): (.+)$", item)
            if m_q:
                clause_lines.append(f"    {kind} {m_q.group(1)} {{ {m_q.group(2)} }}")
            else:
                clause_lines.append(f"    {kind} {{ {item} }}")

    _emit_clauses("requires", old_fn.requires_clauses)
    _emit_clauses("ensures", old_fn.ensures_clauses)
    _emit_clauses("always", old_fn.always_clauses)
    _emit_clauses("spec", old_fn.spec_clauses)
    for extra in old_fn.extra_clauses:
        if ": " in extra:
            head, body = extra.split(": ", 1)
            clause_lines.append(f"    {head} {{ {body} }}")

    gen_decl = old_fn.generics_raw
    clauses_block = ("\n" + "\n".join(clause_lines)) if clause_lines else ""
    if new_fn.impl_owner and old_fn.receiver:
        ind_attrs = "".join(f"    {al}\n" for al in attr_lines)
        ind_clauses = ("\n" + "\n".join(f"    {cl}" for cl in clause_lines)) if clause_lines else ""
        wrapper = (
            f"\nimpl {new_fn.impl_owner} {{\n"
            f"{ind_attrs}"
            f"    pub fn scales_old_contract_wrapper{gen_decl}({old_fn.params_raw}){ret_part}{ind_clauses}\n"
            f"    {{\n"
            f"        self.{new_fn.call_name}({arg_names})\n"
            f"    }}\n"
            f"}}\n"
        )
    else:
        attr_block = "".join(f"{al}\n" for al in attr_lines)
        call_target = f"{new_fn.impl_owner}::{new_fn.call_name}" if new_fn.impl_owner else new_fn.call_name
        wrapper = (
            f"\n{attr_block}"
            f"pub fn scales_old_contract_wrapper{gen_decl}({old_fn.params_raw}){ret_part}{clauses_block}\n"
            f"{{\n"
            f"    {call_target}({arg_names})\n"
            f"}}\n"
        )
    return new_full_source.rstrip("\n") + "\n" + wrapper


def _default_prove_exec(cmd: list[str], cwd: Path, use_wsl: bool | None = None, timeout_s: int = 120) -> tuple[int | None, str]:
    full_cmd = build_backend_cmd(cmd, cwd=cwd, use_wsl=use_wsl)
    if full_cmd and full_cmd[0] in ("wsl", "docker"):
        full_cmd = [resolve_system_binary(full_cmd[0])] + full_cmd[1:]
    try:
        proc = subprocess.run(full_cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout_s, check=False)
        return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        partial = ""
        if exc.stdout:
            partial += exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else str(exc.stdout)
        return None, partial


def prove_contract_inclusion(
    old_fn: FunctionContract,
    new_fn: FunctionContract,
    new_full_source: str,
    *,
    theorem_cmd_template: list[str] | None = None,
    exec_fn: Callable[[list[str], Path], tuple[int | None, str]] | None = None,
    use_wsl: bool | None = None,
) -> tuple[str, list[str], str]:
    """Run Rattle `--trial --only scales_old_contract_wrapper --no-callees` to prove REWORDED vs VERIFIED_COUNTEREXAMPLE."""
    if theorem_cmd_template is not None and not any("{SOURCE}" in tok for tok in theorem_cmd_template):
        raise ValueError(f"{APP_NAME} diff: --theorem-cmd must contain a {{SOURCE}} placeholder for the synthesized wrapper")
    if (
        "#" in old_fn.name
        or "#" in new_fn.name
        or bool(old_fn.mod_path)
        or bool(new_fn.mod_path)
        or old_fn.is_nested_scope
        or new_fn.is_nested_scope
    ):
        return (
            "UNPROVED_REFINEMENT",
            [],
            f"refusing top-level inclusion wrapper for module-scoped, nested, or disambiguated function {new_fn.name!r}",
        )
    if (
        len(old_fn.params) != len(new_fn.params)
        or old_fn.receiver != new_fn.receiver
        or old_fn.return_type != new_fn.return_type
    ):
        return (
            "UNPROVED_REFINEMENT",
            [],
            f"signature shape changed: ({old_fn.params_raw}) -> {old_fn.return_type} vs ({new_fn.params_raw}) -> {new_fn.return_type}",
        )
    wrapper_src = synthesize_inclusion_wrapper(old_fn, new_fn, new_full_source)
    with tempfile.TemporaryDirectory(prefix="scales_diff_", ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        src_dir = td_path / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        probe_file = src_dir / "lib.rt"
        probe_file.write_text(wrapper_src, encoding="utf-8", newline="\n")
        if theorem_cmd_template:
            # Always pass relative "src/lib.rt" (portable across native, WSL2, and Docker -w /work since cwd=td_path)
            cmd = [tok.replace("{SOURCE}", "src/lib.rt") for tok in theorem_cmd_template]
        else:
            rattle_bin = resolve_toolchain_layout().rattle_bin
            cmd = [
                rattle_bin,
                "theorem",
                "--trial",
                "--only",
                "scales_old_contract_wrapper",
                "--no-callees",
                "--crate-name",
                "scales_diff_probe",
                "--output",
                "build/scales_diff_probe.theorem",
                "src/lib.rt",
            ]
        runner = exec_fn or (lambda c, cwd: _default_prove_exec(c, cwd, use_wsl=use_wsl))
        rc, output = runner(cmd, td_path)
    witnesses = scrape_solver_witnesses(output)
    if rc == 0:
        return "REWORDED", [], "machine-checked: new contract implies old contract via scales_old_contract_wrapper"
    if rc == 1:
        if witnesses:
            return "VERIFIED_COUNTEREXAMPLE", witnesses, "prover refused inclusion with concrete solver counterexample"
        return "UNPROVED_REFINEMENT", [], "prover refused inclusion without concrete witness"
    if rc is None or rc == 3:
        return "INCONCLUSIVE_LIMIT", witnesses, "prover hit step/time/memory limit during contract inclusion check"
    return "CHECK_ERROR", witnesses, f"prover returned syntax/usage error (exit={rc})"


def _index_antt_definitions(workspace_dir: Path) -> dict[str, tuple[str, str, set[str]]]:
    """Index `specs/*.antt` and `proofs/Impls.antt` definitions (both 1-line and canonical 2-line signature + equation syntax)."""
    defs: dict[str, tuple[str, str, set[str]]] = {}
    if not workspace_dir.is_dir() or _is_symlink_or_junction(workspace_dir):
        return defs
    for rel, path in walk_workspace_files(workspace_dir):
        if path.suffix != ".antt":
            continue
        is_spec = "/specs/" in f"/{rel}" or rel.startswith("specs/")
        is_impls = path.name == "Impls.antt"
        if not (is_spec or is_impls):
            continue
        try:
            if path.stat().st_size > MAX_DIFF_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        lines = text.replace("\r\n", "\n").split("\n")
        i = 0
        n = len(lines)
        while i < n:
            raw = lines[i]
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip(" "))
            if indent == 0 and stripped and not stripped.startswith(("--", "from ", "pub from ", "mod ", "pub mod ", "open ", "import ")):
                m = ANTT_DEF_START_RE.match(stripped)
                if m:
                    sym = m.group(1) or m.group(2)
                    if not sym or sym in ANTT_KEYWORDS:
                        i += 1
                        continue
                    eq_re = re.compile(rf"^{re.escape(sym)}(?:$|\s|\{{|\[|\(|=|:)")
                    block_lines = [stripped.split("--", 1)[0].strip()]
                    j = i + 1
                    while j < n:
                        nxt = lines[j]
                        nxt_strip = nxt.strip()
                        nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                        if not nxt_strip or nxt_strip.startswith("--"):
                            j += 1
                            continue
                        if nxt_indent > 0:
                            block_lines.append(nxt_strip.split("--", 1)[0].strip())
                            j += 1
                            continue
                        # Canonical AnTT puts equation lines `sym args = ...` at indent 0 right after `abbrev pub sym : Type`
                        if eq_re.match(nxt_strip):
                            block_lines.append(nxt_strip.split("--", 1)[0].strip())
                            j += 1
                            continue
                        break
                    body_norm = "\n".join(re.sub(r"\s+", " ", ln) for ln in block_lines if ln)
                    body_sha = hashlib.sha256(body_norm.encode("utf-8")).hexdigest()
                    refs = set(ANTT_SYM_TOKEN_RE.findall(body_norm)) - {sym} - ANTT_KEYWORDS
                    defs[sym] = (body_sha, rel, refs)
                    i = j
                    continue
            i += 1
    return defs


def detect_transitive_spec_drift(
    old_workspace: Path,
    new_workspace: Path,
    contracts: dict[str, FunctionContract],
) -> dict[str, list[TransitiveSpecDrift]]:
    """Detect functions whose inline contract text stayed unchanged while a transitively referenced spec helper changed."""
    old_defs = _index_antt_definitions(old_workspace)
    new_defs = _index_antt_definitions(new_workspace)
    changed_syms: dict[str, tuple[str, str, str]] = {}
    for sym in sorted(set(old_defs) | set(new_defs)):
        old_sha = old_defs[sym][0] if sym in old_defs else "<absent>"
        new_sha = new_defs[sym][0] if sym in new_defs else "<removed>"
        if old_sha != new_sha:
            rel_file = new_defs[sym][1] if sym in new_defs else old_defs[sym][1]
            changed_syms[sym] = (old_sha, new_sha, rel_file)
    if not changed_syms:
        return {}

    graph: dict[str, set[str]] = {}
    for sym, (_, _, refs) in new_defs.items():
        graph.setdefault(sym, set()).update(refs)
    for sym, (_, _, refs) in old_defs.items():
        graph.setdefault(sym, set()).update(refs)

    drifts_by_fn: dict[str, list[TransitiveSpecDrift]] = {}
    for fn_name, fc in sorted(contracts.items()):
        clause_blob = " ".join(
            fc.requires_clauses + fc.ensures_clauses + fc.always_clauses + fc.spec_clauses + fc.extra_clauses
        )
        seed_tokens = [
            tok for tok in sorted(set(ANTT_SYM_TOKEN_RE.findall(clause_blob))) if tok in graph or tok in changed_syms
        ]
        visited: set[str] = set()
        queue: deque[list[str]] = deque([[tok] for tok in seed_tokens])
        found: list[TransitiveSpecDrift] = []
        seen_changed: set[str] = set()
        while queue:
            chain = queue.popleft()
            cur = chain[-1]
            if cur in visited:
                continue
            visited.add(cur)
            if cur in changed_syms and cur not in seen_changed:
                seen_changed.add(cur)
                old_sha, new_sha, rel_file = changed_syms[cur]
                found.append(
                    TransitiveSpecDrift(
                        fn_name=fn_name,
                        symbol_chain=[fn_name, *chain],
                        changed_symbol=cur,
                        old_sha256=old_sha,
                        new_sha256=new_sha,
                        spec_file=rel_file,
                    )
                )
            for nxt in sorted(graph.get(cur, set())):
                if nxt not in visited and (nxt in graph or nxt in changed_syms):
                    queue.append([*chain, nxt])
        if found:
            drifts_by_fn[fn_name] = found
    return drifts_by_fn


def diff_contract_sources(
    old_source: str,
    new_source: str,
    *,
    prove: bool = False,
    theorem_cmd_template: list[str] | None = None,
    exec_fn: Callable[[list[str], Path], tuple[int | None, str]] | None = None,
    use_wsl: bool | None = None,
    old_workspace: Path | None = None,
    new_workspace: Path | None = None,
) -> list[ContractDiffEntry]:
    """Compare old vs new Rattle contract sources with crate-attr checks, prover-backed inclusion, and transitive spec drift."""
    old_clean, _ = _strip_and_inspect_rt_source(old_source.replace("\r\n", "\n"), source_label="<old>")
    new_clean, _ = _strip_and_inspect_rt_source(new_source.replace("\r\n", "\n"), source_label="<new>")
    old_fattrs = _extract_file_inner_attrs(old_clean)
    new_fattrs = _extract_file_inner_attrs(new_clean)

    entries: list[ContractDiffEntry] = []
    # Check file/crate-level inner attribute downgrades (#![total]/#![never_panics] removed, #![dialect(Rust)]/#![unconfined] added)
    removed_guarantees = (old_fattrs & {"total", "never_panics"}) - new_fattrs
    added_unconfined = (new_fattrs & {"unconfined", "dialect(Rust)"}) - old_fattrs
    if removed_guarantees or added_unconfined:
        details: list[str] = []
        if removed_guarantees:
            details.append(f"removed crate inner attrs {sorted(removed_guarantees)}")
        if added_unconfined:
            details.append(f"added ambient unconfined crate attrs {sorted(added_unconfined)}")
        entries.append(
            ContractDiffEntry(
                fn_name="<crate-attrs>",
                change_kind="EFFECT_ESCALATION",
                verdict="EFFECT_ESCALATION",
                detail="; ".join(details),
            )
        )

    old_map = extract_function_contracts(old_source)
    new_map = extract_function_contracts(new_source)
    transitive_map: dict[str, list[TransitiveSpecDrift]] = {}
    if old_workspace is not None and new_workspace is not None:
        transitive_map = detect_transitive_spec_drift(old_workspace, new_workspace, new_map)

    for fn_name in sorted(set(old_map) | set(new_map)):
        if fn_name not in old_map:
            nf = new_map[fn_name]
            entries.append(
                ContractDiffEntry(
                    fn_name=fn_name,
                    change_kind="ADDED",
                    verdict="UNCHANGED",
                    new_requires=list(nf.requires_clauses),
                    new_ensures=list(nf.ensures_clauses),
                    detail="newly added function",
                )
            )
            continue
        if fn_name not in new_map:
            of = old_map[fn_name]
            entries.append(
                ContractDiffEntry(
                    fn_name=fn_name,
                    change_kind="REMOVED",
                    verdict="CONJECTURAL",
                    old_requires=list(of.requires_clauses),
                    old_ensures=list(of.ensures_clauses),
                    detail="function removed (potential caller break)",
                )
            )
            continue

        of = old_map[fn_name]
        nf = new_map[fn_name]
        if (
            (not of.is_unconfined and nf.is_unconfined)
            or (of.is_total and not nf.is_total)
            or (of.is_never_panics and not nf.is_never_panics)
        ):
            entries.append(
                ContractDiffEntry(
                    fn_name=fn_name,
                    change_kind="EFFECT_ESCALATION",
                    verdict="EFFECT_ESCALATION",
                    old_requires=list(of.requires_clauses),
                    new_requires=list(nf.requires_clauses),
                    old_ensures=list(of.ensures_clauses),
                    new_ensures=list(nf.ensures_clauses),
                    detail="effect/purity boundary weakened (total/never_panics/pure -> weaker or #[unconfined])",
                )
            )
            continue

        def _vis_rank(vis: str) -> int:
            if vis == "pub":
                return 3
            if vis.startswith("pub("):
                return 2
            return 1

        if _vis_rank(of.visibility) > _vis_rank(nf.visibility) or (
            of.visibility.startswith("pub(") and nf.visibility.startswith("pub(") and of.visibility != nf.visibility
        ):
            entries.append(
                ContractDiffEntry(
                    fn_name=fn_name,
                    change_kind="VISIBILITY_REDUCED",
                    verdict="VISIBILITY_REDUCED",
                    old_requires=list(of.requires_clauses),
                    new_requires=list(nf.requires_clauses),
                    old_ensures=list(of.ensures_clauses),
                    new_ensures=list(nf.ensures_clauses),
                    detail=f"function visibility narrowed ({of.visibility or 'private'} -> {nf.visibility or 'private'})",
                )
            )
            continue

        same_clauses = (
            of.requires_clauses == nf.requires_clauses
            and of.ensures_clauses == nf.ensures_clauses
            and of.always_clauses == nf.always_clauses
            and of.spec_clauses == nf.spec_clauses
            and of.extra_clauses == nf.extra_clauses
            and of.generics_raw == nf.generics_raw
            and of.params == nf.params
            and of.receiver == nf.receiver
            and of.return_type == nf.return_type
        )
        t_drifts = transitive_map.get(fn_name, [])
        if same_clauses:
            if t_drifts:
                entries.append(
                    ContractDiffEntry(
                        fn_name=fn_name,
                        change_kind="TRANSITIVE_SPEC_DRIFT",
                        verdict="TRANSITIVE_SPEC_DRIFT",
                        old_requires=list(of.requires_clauses),
                        new_requires=list(nf.requires_clauses),
                        old_ensures=list(of.ensures_clauses),
                        new_ensures=list(nf.ensures_clauses),
                        transitive_drifts=[asdict(d) for d in t_drifts],
                        detail=f"surface contract unchanged, but {len(t_drifts)} transitively referenced spec definition(s) changed",
                    )
                )
            else:
                entries.append(
                    ContractDiffEntry(
                        fn_name=fn_name,
                        change_kind="UNCHANGED",
                        verdict="UNCHANGED",
                        old_requires=list(of.requires_clauses),
                        new_requires=list(nf.requires_clauses),
                        old_ensures=list(of.ensures_clauses),
                        new_ensures=list(nf.ensures_clauses),
                        detail="contract unchanged",
                    )
                )
            continue

        if prove:
            verdict, witnesses, detail = prove_contract_inclusion(
                of,
                nf,
                new_source,
                theorem_cmd_template=theorem_cmd_template,
                exec_fn=exec_fn,
                use_wsl=use_wsl,
            )
        else:
            verdict = "CONJECTURAL"
            witnesses = []
            detail = "contract clauses changed (run with --prove to machine-check inclusion)"
        change_kind = "CONTRACT_CHANGED"
        # NEVER let a cosmetic clause rewording mask transitive AnTT spec helper drift as REWORDED (exit 0)!
        if t_drifts and verdict == "REWORDED":
            verdict = "TRANSITIVE_SPEC_DRIFT"
            change_kind = "TRANSITIVE_SPEC_DRIFT"
            detail = (
                f"surface clauses reworded, but {len(t_drifts)} transitively referenced AnTT spec definition(s) changed "
                "(prover inclusion cannot certify cross-spec equivalence)"
            )
        entries.append(
            ContractDiffEntry(
                fn_name=fn_name,
                change_kind=change_kind,
                verdict=verdict,
                old_requires=list(of.requires_clauses),
                new_requires=list(nf.requires_clauses),
                old_ensures=list(of.ensures_clauses),
                new_ensures=list(nf.ensures_clauses),
                witnesses=witnesses,
                transitive_drifts=[asdict(d) for d in t_drifts],
                detail=detail,
            )
        )
    return entries


def format_contract_diff_report(entries: list[ContractDiffEntry]) -> str:
    lines = [f"[{APP_NAME} diff] functions_analyzed={len(entries)}"]
    for e in entries:
        lines.append(f"  - {e.fn_name}: {e.change_kind} [{e.verdict}] {e.detail}")
        for w in e.witnesses:
            lines.append(f"      witness: {w}")
        for td in e.transitive_drifts:
            chain = " -> ".join(str(s) for s in td.get("symbol_chain", []))
            lines.append(f"      transitive_drift: {chain} ({td.get('spec_file', '')})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    import shlex
    import sys

    parser = argparse.ArgumentParser(prog="scales diff")
    parser.add_argument("old_file", type=Path, help="Old .rt/.rs source file")
    parser.add_argument("new_file", type=Path, help="New .rt/.rs source file")
    parser.add_argument("--prove", action="store_true", help="Synthesize old-contract wrapper and machine-check inclusion via Rattle")
    parser.add_argument("--theorem-cmd", default="", help="Optional custom prover command template (must contain {SOURCE} placeholder)")
    parser.add_argument("--use-wsl", action="store_true", help="Force running prover inside WSL2")
    parser.add_argument("--old-workspace", type=Path, default=None, help="Optional old crate/workspace root for transitive spec drift")
    parser.add_argument("--new-workspace", type=Path, default=None, help="Optional new crate/workspace root for transitive spec drift")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    for label, p in (("old_file", args.old_file), ("new_file", args.new_file)):
        if _is_symlink_or_junction(p) or not p.is_file():
            print(f"{APP_NAME} diff: invalid or missing {label}: {p}", file=sys.stderr)
            return 2
        if p.stat().st_size > MAX_DIFF_FILE_BYTES:
            print(f"{APP_NAME} diff: {label} exceeds {MAX_DIFF_FILE_BYTES} bytes: {p}", file=sys.stderr)
            return 2
    for label, ws_p in (("old_workspace", args.old_workspace), ("new_workspace", args.new_workspace)):
        if ws_p is not None and (_is_symlink_or_junction(ws_p) or not ws_p.is_dir()):
            print(f"{APP_NAME} diff: invalid or missing --{label.replace('_', '-')}: {ws_p}", file=sys.stderr)
            return 2

    old_src = args.old_file.read_text(encoding="utf-8")
    new_src = args.new_file.read_text(encoding="utf-8")
    tpl = shlex.split(args.theorem_cmd) if args.theorem_cmd.strip() else None
    try:
        entries = diff_contract_sources(
            old_src,
            new_src,
            prove=bool(args.prove),
            theorem_cmd_template=tpl,
            use_wsl=(True if args.use_wsl else None),
            old_workspace=args.old_workspace,
            new_workspace=args.new_workspace,
        )
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps([e.to_dict() for e in entries], indent=2))
    else:
        print(format_contract_diff_report(entries))

    # Fail closed on ANY verdict that is not UNCHANGED or machine-verified REWORDED (catches INCONCLUSIVE_LIMIT & CONJECTURAL)
    safe_verdicts = {"UNCHANGED", "REWORDED"}
    return 1 if any(e.verdict not in safe_verdicts for e in entries) else 0


if __name__ == "__main__":
    raise SystemExit(main())
