"""Deterministic workspace intelligence for Scales v0.2: lemmas, impact DAG, toolchain pins, and unconfined surface."""

from __future__ import annotations

import hashlib
import os
import re
import tomllib
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

from runner.os_layer import APP_NAME, SAFE_CRATE_RE, walk_workspace_files

SCAN_SKIP_DIRS = frozenset(
    {".git", "target", "build", ".scales_cache", "node_modules", "__pycache__", ".venv", "venv"}
)

MAX_INTEL_FILE_BYTES = 2 * 1024 * 1024
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")

# AnTT public lemma / abbrev / data / record headers (preserves ?, ', - suffixes)
ANTT_PUB_DECL_RE = re.compile(
    r"^(?:(abbrev|data|record)\s+pub|pub(?:\s+(abbrev|data|record))?)\s+"
    r"([A-Za-z_][A-Za-z0-9_?'\-]*)(?=$|\s|:|\(|\[|\{)(.*)$"
)
ANTT_IGNORE_FIRST = frozenset({"from", "mod", "use", "where", "open"})
ANTT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_?'\-]*")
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

UNCONFINED_EXACT_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*unconfined$")
CFG_ATTR_UNCONFINED_RE = re.compile(r"^cfg_attr\s*\(.*\bunconfined\b.*\)$", re.DOTALL)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FN_MODIFIERS = frozenset({"pub", "default", "const", "async", "unsafe", "extern"})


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


def _resolve_relative_no_symlink(base_dir: Path, rel_path: str) -> Path | None:
    """Resolve a relative path from base_dir while rejecting absolute paths, NULs, and any symlink component."""
    if not rel_path or "\x00" in rel_path:
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return None
    cur = base_dir
    if cur.is_symlink():
        return None
    for part in norm.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            cur = cur.parent
            if cur.is_symlink():
                return None
        else:
            cur = cur / part
            if cur.is_symlink():
                return None
    return cur


def index_workspace_lemmas(workspace_dir: Path) -> list[LemmaEntry]:
    """Deterministically index all public lemmas, abbrevs, data, and records across workspace .antt files."""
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
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("--") or raw[:1].isspace():
                i += 1
                continue
            m = ANTT_PUB_DECL_RE.match(stripped)
            if not m:
                i += 1
                continue
            kind = (m.group(1) or m.group(2) or "lemma").strip()
            name = m.group(3).strip()
            if name in ANTT_IGNORE_FIRST:
                i += 1
                continue
            rest = m.group(4).split("--", 1)[0].strip()
            sig_parts = [f"{name} {rest}".strip()] if rest else [name]
            j = i + 1
            while j < len(lines) and len(" ".join(sig_parts)) < 220:
                nxt = lines[j]
                nxt_strip = nxt.strip()
                if not nxt_strip or nxt_strip.startswith("--"):
                    break
                if not nxt[:1].isspace():
                    break
                clean_nxt = nxt_strip.split("--", 1)[0].strip()
                if clean_nxt.startswith("|") or clean_nxt.startswith("="):
                    break
                sig_parts.append(clean_nxt)
                j += 1
            sig = re.sub(r"\s+", " ", " ".join(sig_parts)).strip()
            if len(sig) > 200:
                sig = sig[:197] + "..."
            entries.append(LemmaEntry(name=name, kind=kind, file=rel, line=i + 1, signature=sig))
            i = j
    entries.sort(key=lambda e: (e.name, e.file, e.line))
    return entries


def search_lemmas(workspace_dir: Path, query: str, limit: int = 10) -> list[LemmaEntry]:
    """Search indexed workspace lemmas by symbol name or signature substring."""
    q = query.strip()
    if not q:
        return index_workspace_lemmas(workspace_dir)[:limit]
    ql = q.lower()
    ranked: list[tuple[int, str, str, int, LemmaEntry]] = []
    for entry in index_workspace_lemmas(workspace_dir):
        nl = entry.name.lower()
        sl = entry.signature.lower()
        if nl == ql:
            tier = 0
        elif nl.startswith(ql):
            tier = 1
        elif ql in nl:
            tier = 2
        elif ql in sl:
            tier = 3
        else:
            continue
        ranked.append((tier, entry.name, entry.file, entry.line, entry))
    ranked.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return [item[4] for item in ranked[:limit]]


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


def _strip_rt_comments_and_strings(text: str) -> str:
    """Single-pass Rust/Rattle lexer replacing //, nested /*...*/, strings, raw strings, and char literals with spaces."""
    out: list[str] = []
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
        # Raw string r"...", r#"..."#, br#"..."#
        if (ch == "r" or (ch == "b" and i + 1 < n and text[i + 1] == "r")) and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            j = i + (2 if ch == "b" else 1)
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
        # Normal / byte string literal "..."
        if ch == '"':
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
        # Char literal ('a', '\'', '\x7f', '\u{...}') without eating lifetimes ('a)
        if ch == "'":
            if i + 2 < n and text[i + 1] != "\\" and text[i + 1] != "'" and text[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
            if i + 2 < n and text[i + 1] == "\\":
                k = i + 2
                while k < n and k < i + 12 and text[k] != "'" and text[k] != "\n":
                    k += 1
                if k < n and text[k] == "'":
                    out.append(" " * (k - i + 1))
                    i = k + 1
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _attr_marks_unconfined(inner: str) -> bool:
    compact = re.sub(r"\s+", " ", inner).strip()
    if UNCONFINED_EXACT_RE.match(compact):
        return True
    if CFG_ATTR_UNCONFINED_RE.match(compact):
        return True
    return False


def _scan_stripped_unconfined_fns(cleaned: str) -> set[str]:
    """Token-stream parser finding all #[unconfined] / #[cfg_attr(..., unconfined)] functions across newlines."""
    found: set[str] = set()
    n = len(cleaned)
    i = 0
    pending_unconfined = False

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

    while i < n:
        i = _skip_ws(i)
        if i >= n:
            break
        # Outer attribute #[ ... ] (ignore inner #![...])
        if cleaned[i] == "#":
            j = _skip_ws(i + 1)
            if j < n and cleaned[j] == "!":
                k = _skip_ws(j + 1)
                if k < n and cleaned[k] == "[":
                    i = _skip_balanced(k, "[", "]")
                    continue
            if j < n and cleaned[j] == "[":
                end = _skip_balanced(j, "[", "]")
                inner = cleaned[j + 1 : end - 1]
                if _attr_marks_unconfined(inner):
                    pending_unconfined = True
                i = end
                continue
            pending_unconfined = False
            i += 1
            continue

        if pending_unconfined:
            m_id = IDENT_RE.match(cleaned, i)
            if m_id:
                tok = m_id.group(0)
                if tok == "fn":
                    j = _skip_ws(m_id.end())
                    m_name = IDENT_RE.match(cleaned, j)
                    if m_name:
                        found.add(m_name.group(0))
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

        # Advance past identifier or single punctuation char
        m_id = IDENT_RE.match(cleaned, i)
        if m_id:
            i = m_id.end()
        else:
            i += 1
    return found


def scan_crate_unconfined_checked(
    crate_dir: Path,
    root_rel: str | None = None,
) -> tuple[list[str], list[str]]:
    """Scan ALL .rt/.rs files in crate_dir (plus explicit root_rel) failing closed on symlinks, OSErrors, or >2 MiB files."""
    if crate_dir.is_symlink():
        return [], [f"{APP_NAME}: refusing symlink crate directory: {crate_dir}"]
    if not crate_dir.is_dir():
        return [], [f"{APP_NAME}: crate directory not found: {crate_dir}"]

    found: set[str] = set()
    errors: list[str] = []
    seen_files: set[Path] = set()

    def _scan_one(fpath: Path) -> None:
        if fpath.is_symlink():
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
        found.update(_scan_stripped_unconfined_fns(_strip_rt_comments_and_strings(raw)))

    for root, dirs, files in os.walk(crate_dir, followlinks=False):
        root_p = Path(root)
        kept: list[str] = []
        for d in sorted(dirs):
            if d in SCAN_SKIP_DIRS or d.startswith("bazel-"):
                continue
            dp = root_p / d
            if dp.is_symlink():
                errors.append(f"{APP_NAME}: refusing symlink directory during unconfined scan: {dp}")
                continue
            kept.append(d)
        dirs[:] = kept
        for fname in sorted(files):
            fp = root_p / fname
            if fp.suffix in (".rt", ".rs"):
                _scan_one(fp)

    if root_rel:
        explicit = _resolve_relative_no_symlink(crate_dir, root_rel)
        if explicit is None:
            errors.append(f"{APP_NAME}: refusing unsafe or symlinked crate root: {root_rel!r}")
        elif explicit.exists():
            _scan_one(explicit)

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
    deps = _extract_path_deps(data.get("dependencies"))
    ws_deps = _extract_path_deps(ws_sec.get("dependencies"))
    for k, v in ws_deps.items():
        deps.setdefault(k, v)

    pkg_name = str(pkg.get("name", "")) if isinstance(pkg.get("name"), str) else ""
    pkg_root = str(pkg.get("root", "src/lib.rt")) if isinstance(pkg.get("root"), str) else "src/lib.rt"
    o3 = bool(bld.get("o3", pkg.get("o3", False)))
    whole_program = bool(bld.get("whole_program", pkg.get("whole_program", False)))

    inline_crates: list[dict[str, object]] = []
    raw_crates = data.get("crate")
    if isinstance(raw_crates, list):
        for item in raw_crates:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                c_deps = _extract_path_deps(item.get("dependencies"))
                c_dep_list = item.get("deps") if isinstance(item.get("deps"), list) else []
                inline_crates.append(
                    {
                        "name": str(item["name"]),
                        "root": str(item.get("root", "src/lib.rt")),
                        "deps": [str(d) for d in c_dep_list if isinstance(d, str)],
                        "dep_paths": c_deps,
                    }
                )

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

    if workspace_dir.is_symlink():
        return {}, [f"{APP_NAME}: refusing symlink workspace directory: {workspace_dir}"]

    root_manifest = workspace_dir / "Scales.toml"
    if root_manifest.is_symlink():
        return {}, [f"{APP_NAME}: refusing symlink manifest: {root_manifest}"]
    if root_manifest.is_file():
        # Authoritative root manifest: never let arbitrary unreferenced subdirs shadow workspace crates
        queue.append(workspace_dir)
    else:
        for _, path in walk_workspace_files(workspace_dir):
            if path.name == "Scales.toml":
                queue.append(path.parent)

    while queue:
        cdir = queue.popleft()
        if cdir.is_symlink():
            errors.append(f"{APP_NAME}: refusing symlink crate directory: {cdir}")
            continue
        try:
            resolved = cdir.resolve()
        except OSError:
            continue
        if resolved in visited_dirs:
            continue
        manifest = cdir / "Scales.toml"
        if manifest.is_symlink():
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
                if "/" in raw_root:
                    sub_rel = raw_root.split("/src/", 1)[0] if "/src/" in raw_root else str(Path(raw_root).parent)
                    cand_sub = _resolve_relative_no_symlink(cdir, sub_rel)
                    if cand_sub is not None and cand_sub.is_dir():
                        c_sub = cand_sub
                dep_paths_map: dict[str, str] = dict(item["dep_paths"])  # type: ignore[arg-type]
                crates[cname] = {
                    "name": cname,
                    "dir": c_sub,
                    "root": raw_root,
                    "deps": sorted(set(list(item["deps"]) + list(dep_paths_map.keys()))),  # type: ignore[arg-type]
                    "dep_paths": dep_paths_map,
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

    # Resolve aliased path dependencies to their actual target crate names
    for info in crates.values():
        resolved_dirs = info.get("dep_resolved_dirs")
        if isinstance(resolved_dirs, dict) and resolved_dirs:
            actual_deps: set[str] = set()
            for dep_alias in info["deps"]:  # type: ignore[union-attr]
                target_dir = resolved_dirs.get(dep_alias)
                if isinstance(target_dir, Path) and target_dir in dir_to_name:
                    actual_deps.add(dir_to_name[target_dir])
                else:
                    actual_deps.add(str(dep_alias))
            info["deps"] = sorted(actual_deps)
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
    if lock_path.is_symlink():
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
            "errors": [f"{APP_NAME}: refusing symlink lockfile: {lock_path}"],
        }
    if not lock_path.exists():
        return {"rattle_toolchain_sha256": None, "checked_logic_sha256": None, "crates": {}, "errors": []}
    if not lock_path.is_file():
        return {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "crates": {},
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
            crates[cname] = {"name": cname, "path": cpath_raw, "unconfined_fns": unconfined_val}

    return {
        "rattle_toolchain_sha256": rattle_sha,
        "checked_logic_sha256": logic_sha,
        "crates": crates,
        "errors": errors,
    }


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_lockfile_toolchain(
    workspace_dir: Path,
    actual_rattle_sha256: str | None = None,
    actual_logic_sha256: str | None = None,
) -> list[str]:
    """Fail closed if Scales.lock is malformed or pins rattle_toolchain_sha256/checked_logic_sha256 and live hash mismatches."""
    lock_path = workspace_dir / "Scales.lock"
    if not lock_path.exists() and not lock_path.is_symlink():
        return []
    meta = parse_lockfile_security(lock_path)
    errors: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
    pinned_rattle = meta["rattle_toolchain_sha256"]
    if pinned_rattle is not None:
        pinned_str = str(pinned_rattle)
        if not SHA64_RE.match(pinned_str):
            errors.append(f"{APP_NAME}: malformed rattle_toolchain_sha256 in Scales.lock: {pinned_str!r}")
        else:
            effective = actual_rattle_sha256 or os.environ.get("SCALES_TOOLCHAIN_SHA256", "").strip()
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
            effective_l = actual_logic_sha256 or os.environ.get("SCALES_CHECKED_LOGIC_SHA256", "").strip()
            if not effective_l:
                errors.append(
                    f"{APP_NAME}: Scales.lock pins checked_logic_sha256={pinned_l}, but live checked-logic hash could not be resolved"
                )
            elif effective_l != pinned_l:
                errors.append(
                    f"{APP_NAME}: checked-logic drift! Scales.lock pins checked_logic_sha256={pinned_l}, got {effective_l}"
                )
    return errors


def verify_lockfile_unconfined(workspace_dir: Path) -> list[str]:
    """Fail closed if any crate introduces an #[unconfined] function not allowlisted in Scales.lock."""
    lock_path = workspace_dir / "Scales.lock"
    if not lock_path.exists() and not lock_path.is_symlink():
        return []
    meta = parse_lockfile_security(lock_path)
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
        if cdir is None:
            errors.append(
                f"{APP_NAME}: Scales.lock pins unconfined_fns for crate {cname!r}, but crate directory could not be resolved"
            )
            continue
        actual_fns, scan_errs = scan_crate_unconfined_checked(cdir, root_rel=croot)
        errors.extend(scan_errs)
        unexpected = sorted(set(actual_fns) - set(pinned_fns))  # type: ignore[arg-type]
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
