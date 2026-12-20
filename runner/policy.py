"""Optional call-site `used_functional` `[policy]` tier enforcing non-vacuous ensures on called dependency functions."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from runner.os_layer import APP_NAME, _is_symlink_or_junction, walk_workspace_files
from runner.workspace_intel import (
    _discover_workspace_crates_checked,
    _read_bounded_text,
    _strip_and_inspect_rt_source,
)

ALLOWED_CALL_SITE_POLICIES = frozenset({"off", "used_functional", "all"})
PUB_FN_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?:(?:const|async|unsafe)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)")
CLAUSE_RE = re.compile(
    r"\b(requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost)"
    r"(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\{"
)
_TRIVIAL_ATOM = r"(?:⊤|true|True|1\s*(?:==|≡)\s*1|0\s*(?:==|≡)\s*0)"
VACUOUS_BODY_RE = re.compile(
    rf"^\s*\(*\s*{_TRIVIAL_ATOM}(?:\s*(?:×|&&|/\\)\s*\(*\s*{_TRIVIAL_ATOM}\s*\)*)*\s*\)*\s*$"
)


def parse_workspace_policy(workspace_dir: Path) -> tuple[dict[str, str], list[str]]:
    """Read `[policy]` settings from root `Scales.toml` (failing closed on malformed or oversized manifests)."""
    manifest = workspace_dir / "Scales.toml"
    if _is_symlink_or_junction(manifest):
        return {"call_site_proof": "off"}, [f"{APP_NAME}: refusing symlink manifest during [policy] check: {manifest}"]
    if not manifest.is_file():
        return {"call_site_proof": "off"}, []
    try:
        data = tomllib.loads(_read_bounded_text(manifest))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return {"call_site_proof": "off"}, [f"{APP_NAME}: failed to read [policy] from Scales.toml: {exc}"]
    pol = data.get("policy")
    if pol is None:
        return {"call_site_proof": "off"}, []
    if not isinstance(pol, dict):
        return {"call_site_proof": "off"}, [f"{APP_NAME}: malformed [policy] table in Scales.toml"]
    raw_mode = pol.get("call_site_proof", "off")
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ALLOWED_CALL_SITE_POLICIES:
        return {"call_site_proof": "off"}, [
            f"{APP_NAME}: invalid [policy].call_site_proof={raw_mode!r} (expected one of: off, used_functional, all)"
        ]
    return {"call_site_proof": raw_mode.strip().lower()}, []


PUB_TRAIT_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?:unsafe\s+)?trait\s+[A-Za-z_][A-Za-z0-9_]*")
TRAIT_IMPL_RE = re.compile(r"\b(?:unsafe\s+)?impl\b(?:\s*<[^>]*>)?\s+[^{;]+?\bfor\b[^{;]+\{")
ANY_FN_RE = re.compile(r"(?:(?:const|async|unsafe)\s+)*\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
SELF_RECEIVER_RE = re.compile(r"^\s*(?:&(?:'[A-Za-z_][A-Za-z0-9_]*\s+)?(?:mut\s+)?|mut\s+)?self(?:\s*[:,\)]|$)")
METHOD_CALL_RE = re.compile(r"\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:::<|\()")


def _fn_has_self_receiver(cleaned: str, start_pos: int) -> bool:
    """Return True if the function header starting right after its name declares a `self`/`&self`/`&mut self` receiver."""
    n = len(cleaned)
    pos = start_pos
    while pos < n and cleaned[pos].isspace():
        pos += 1
    if pos < n and cleaned[pos] == "<":
        depth = 1
        pos += 1
        while pos < n and depth > 0:
            if cleaned[pos] == "-" and pos + 1 < n and cleaned[pos + 1] == ">":
                pos += 2
                continue
            if cleaned[pos] == "<":
                depth += 1
            elif cleaned[pos] == ">":
                depth -= 1
            pos += 1
        while pos < n and cleaned[pos].isspace():
            pos += 1
    if pos >= n or cleaned[pos] != "(":
        return False
    p_start = pos + 1
    depth = 1
    pos += 1
    while pos < n and depth > 0:
        if cleaned[pos] == "(":
            depth += 1
        elif cleaned[pos] == ")":
            depth -= 1
        pos += 1
    params = cleaned[p_start : pos - 1]
    first_param = params.split(",", 1)[0]
    return bool(SELF_RECEIVER_RE.match(first_param))


def _scan_fn_has_non_vacuous_ensures(cleaned: str, start_pos: int) -> bool:
    n = len(cleaned)
    pos = start_pos
    has_non_vacuous_ensures = False
    while pos < n:
        ch = cleaned[pos]
        if ch == ";":
            break
        if ch in "(<[":
            close_ch = {"(": ")", "<": ">", "[": "]"}[ch]
            depth = 1
            pos += 1
            while pos < n and depth > 0:
                if ch == "<" and cleaned[pos] == "-" and pos + 1 < n and cleaned[pos + 1] == ">":
                    pos += 2
                    continue
                if cleaned[pos] == ch:
                    depth += 1
                elif cleaned[pos] == close_ch:
                    depth -= 1
                pos += 1
            continue
        cm = CLAUSE_RE.match(cleaned, pos)
        if cm:
            kind = cm.group(1)
            b_open = cm.end() - 1
            depth = 1
            k = b_open + 1
            while k < n and depth > 0:
                if cleaned[k] == "{":
                    depth += 1
                elif cleaned[k] == "}":
                    depth -= 1
                k += 1
            body = cleaned[b_open + 1 : k - 1]
            if kind == "ensures" and body.strip() and not VACUOUS_BODY_RE.match(body):
                has_non_vacuous_ensures = True
            pos = k
            continue
        if ch == "{":
            break
        pos += 1
    return has_non_vacuous_ensures


def _path_in_other_crate(path: Path, caller_dir: Path, other_crate_dirs: set[Path]) -> bool:
    try:
        p_res = path.resolve()
        c_res = caller_dir.resolve()
    except OSError:
        return False
    for odir in other_crate_dirs:
        if odir == c_res:
            continue
        if c_res in odir.parents and (odir == p_res or odir in p_res.parents):
            return True
    # Also skip any nested directory that declares its own Scales.toml (independent subcrate)
    cur = p_res.parent
    while cur != c_res and cur.parent != cur:
        if (cur / "Scales.toml").is_file():
            return True
        cur = cur.parent
    return False


def _index_crate_pub_fn_ensures(
    crate_dir: Path,
    other_crate_dirs: set[Path] | None = None,
) -> tuple[dict[str, bool], set[str], list[str]]:
    """Map every public fn/method/pub-trait/trait-impl fn to True ONLY if ALL defs carry non-vacuous `ensures`, plus method names."""
    occurrences: dict[str, list[bool]] = {}
    method_names: set[str] = set()
    read_errors: list[str] = []
    excluded = other_crate_dirs or set()
    if not crate_dir.is_dir() or _is_symlink_or_junction(crate_dir):
        return {}, method_names, read_errors
    for _, path in walk_workspace_files(crate_dir):
        if path.suffix.lower() not in (".rt", ".rs"):
            continue
        if _path_in_other_crate(path, crate_dir, excluded):
            continue
        try:
            raw = _read_bounded_text(path)
        except (OSError, ValueError) as exc:
            read_errors.append(f"{APP_NAME}: [policy] failed to inspect dependency source {path.name}: {exc}")
            continue
        cleaned, _ = _strip_and_inspect_rt_source(raw, source_label=str(path))
        seen_spans: set[int] = set()
        for m in PUB_FN_RE.finditer(cleaned):
            fn_name = m.group(1)
            seen_spans.add(m.end())
            occurrences.setdefault(fn_name, []).append(_scan_fn_has_non_vacuous_ensures(cleaned, m.end()))
            if _fn_has_self_receiver(cleaned, m.end()):
                method_names.add(fn_name)
        # Also index methods inside `pub trait ... { ... }` and `impl Trait for Type { ... }` (which omit `pub`)
        n = len(cleaned)
        block_opens: list[int] = []
        for tm in PUB_TRAIT_RE.finditer(cleaned):
            b_open = cleaned.find("{", tm.end())
            if b_open != -1:
                block_opens.append(b_open)
        for im in TRAIT_IMPL_RE.finditer(cleaned):
            block_opens.append(im.end() - 1)
        for b_open in block_opens:
            depth = 1
            k = b_open + 1
            while k < n and depth > 0:
                if cleaned[k] == "{":
                    depth += 1
                elif cleaned[k] == "}":
                    depth -= 1
                k += 1
            block_body = cleaned[b_open + 1 : k - 1]
            for fm in ANY_FN_RE.finditer(block_body):
                abs_end = b_open + 1 + fm.end()
                if abs_end in seen_spans:
                    continue
                seen_spans.add(abs_end)
                fn_name = fm.group(1)
                occurrences.setdefault(fn_name, []).append(
                    _scan_fn_has_non_vacuous_ensures(block_body, fm.end())
                )
                if _fn_has_self_receiver(block_body, fm.end()):
                    method_names.add(fn_name)
    return {fn_name: all(flags) for fn_name, flags in occurrences.items()}, method_names, read_errors


def _split_top_level_commas(text: str) -> list[str]:
    items: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            seg = text[start:idx].strip()
            if seg:
                items.append(seg)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        items.append(tail)
    return items


def _expand_use_tree(tree_text: str, prefix: list[str]) -> list[tuple[list[str], str | None]]:
    """Recursively expand Rust/Rattle `use` trees including nested braces, `self`, `*`, `as`, and leading `::`."""
    s = tree_text.strip()
    if not s:
        return []
    if s.startswith("::"):
        s = s[2:].strip()
    if s.startswith("{") and s.endswith("}"):
        out: list[tuple[list[str], str | None]] = []
        for item in _split_top_level_commas(s[1:-1]):
            out.extend(_expand_use_tree(item, prefix))
        return out
    brace_idx = s.find("{")
    if brace_idx != -1 and s.endswith("}"):
        head = s[:brace_idx].strip().rstrip(":").strip()
        head_segs = [seg for seg in head.split("::") if seg] if head else []
        out = []
        for item in _split_top_level_commas(s[brace_idx + 1 : -1]):
            out.extend(_expand_use_tree(item, prefix + head_segs))
        return out
    m_as = re.match(r"^(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", s)
    alias: str | None = None
    path_part = s
    if m_as:
        path_part = m_as.group(1).strip()
        alias = m_as.group(2).strip()
    segs = [seg for seg in path_part.split("::") if seg]
    if not segs:
        return []
    full = prefix + segs
    if full and full[-1] == "self":
        full = full[:-1]
    if not full:
        return []
    return [(full, alias)]


USE_STMT_RE = re.compile(r"\b(?P<vis>pub(?:\s*\([^)]*\))?\s+)?use\s+(?P<tree>[^;]+);")


def _find_referenced_dep_functions(
    caller_dir: Path,
    dep_alias_to_target: dict[str, str],
    dep_fn_ensures: dict[str, dict[str, bool]],
    dep_method_names: dict[str, set[str]] | None = None,
    other_crate_dirs: set[Path] | None = None,
) -> tuple[dict[str, set[str]], list[str]]:
    """Detect dependency function references via qualified paths, use-trees, chained aliases, globs, and `.method()` calls."""
    targets = set(dep_alias_to_target.values())
    referenced: dict[str, set[str]] = {t: set() for t in targets}
    unresolved_errors: list[str] = []
    excluded = other_crate_dirs or set()
    if not dep_alias_to_target or not caller_dir.is_dir() or _is_symlink_or_junction(caller_dir):
        return referenced, unresolved_errors

    for _, path in walk_workspace_files(caller_dir):
        if path.suffix.lower() not in (".rt", ".rs"):
            continue
        if _path_in_other_crate(path, caller_dir, excluded):
            continue
        try:
            cleaned, _ = _strip_and_inspect_rt_source(_read_bounded_text(path), source_label=str(path))
        except (OSError, ValueError) as exc:
            unresolved_errors.append(f"{APP_NAME}: [policy] failed to inspect caller source {path.name}: {exc}")
            continue

        norm = re.sub(r"\s*::\s*", "::", cleaned)
        no_use = USE_STMT_RE.sub(" ", norm)

        # Expand all use statements once
        expanded_uses: list[tuple[bool, list[str], str | None]] = []
        for um in USE_STMT_RE.finditer(norm):
            is_reexport = bool(um.group("vis"))
            for segs, alias in _expand_use_tree(um.group("tree"), []):
                expanded_uses.append((is_reexport, segs, alias))

        # Fixpoint over chained crate aliases (`use dep as d1; use d1 as d2;`) and submodule/type/trait imports
        file_alias_map: dict[str, str] = dict(dep_alias_to_target)
        sub_alias_map: dict[str, str] = {}
        for _ in range(8):
            changed = False
            for _is_reexp, segs, alias in expanded_uses:
                if not segs:
                    continue
                head = segs[0]
                if head not in file_alias_map:
                    continue
                target_dep = file_alias_map[head]
                if len(segs) == 1:
                    if alias and alias not in file_alias_map:
                        file_alias_map[alias] = target_dep
                        changed = True
                elif segs[-1] != "*":
                    local_name = alias or segs[-1]
                    if local_name not in sub_alias_map:
                        sub_alias_map[local_name] = target_dep
                        changed = True
            if not changed:
                break

        # 1. Inspect every expanded `use` binding referencing a dependency crate
        for is_reexport, segs, alias in expanded_uses:
            if not segs or segs[0] not in file_alias_map:
                continue
            target_dep = file_alias_map[segs[0]]
            if segs[-1] == "*" or (len(segs) == 1 and is_reexport):
                for fn_name in dep_fn_ensures.get(target_dep, {}):
                    if is_reexport or re.search(rf"\b{re.escape(fn_name)}\b", no_use):
                        referenced[target_dep].add(fn_name)
                continue
            if len(segs) < 2:
                continue
            orig_item = segs[-1]
            local_name = alias or orig_item
            if is_reexport or re.search(rf"\b{re.escape(local_name)}\b", no_use):
                if orig_item in dep_fn_ensures.get(target_dep, {}):
                    referenced[target_dep].add(orig_item)
                elif re.search(rf"\b{re.escape(local_name)}\s*(?:::<|\()", no_use) and orig_item[0].islower():
                    unresolved_errors.append(
                        f"{APP_NAME}: [policy] unresolved call `{target_dep}::{orig_item}` (via `{local_name}`) cannot be verified as functional"
                    )

        # 2. Qualified path references outside `use` statements: covers crate aliases, submodules, types, and traits
        combined_prefixes: dict[str, str] = {}
        combined_prefixes.update(sub_alias_map)
        combined_prefixes.update(file_alias_map)
        if combined_prefixes:
            pref_alt = "|".join(re.escape(k) for k in sorted(combined_prefixes, key=len, reverse=True))
            qual_ref_re = re.compile(rf"(?:::|\b)({pref_alt})((?:::[A-Za-z_][A-Za-z0-9_]*)+)\b")
            for qm in qual_ref_re.finditer(no_use):
                target_dep = combined_prefixes[qm.group(1)]
                segs = [s for s in qm.group(2).split("::") if s]
                if not segs:
                    continue
                leaf = segs[-1]
                after = no_use[qm.end() :].lstrip()
                is_call_like = after.startswith(("(", "::<"))
                if leaf in dep_fn_ensures.get(target_dep, {}):
                    referenced[target_dep].add(leaf)
                elif is_call_like and leaf[0].islower():
                    unresolved_errors.append(
                        f"{APP_NAME}: [policy] unresolved call `{target_dep}::{leaf}` cannot be verified as functional"
                    )

        # 3. Conservative method-call detection (`val.method(...)` / `val.method::<T>(...)`) for dependency receiver methods
        if dep_method_names:
            for mm in METHOD_CALL_RE.finditer(no_use):
                m_name = mm.group(1)
                for target_dep in targets:
                    if m_name in dep_method_names.get(target_dep, set()):
                        referenced[target_dep].add(m_name)
    return referenced, unresolved_errors


def audit_call_site_proof_policy(workspace_dir: Path) -> list[str]:
    """Enforce `[policy].call_site_proof` (`off` | `used_functional` | `all`) over all direct and transitive workspace dependency calls."""
    pol, errors = parse_workspace_policy(workspace_dir)
    if errors or pol["call_site_proof"] == "off":
        return errors
    mode = pol["call_site_proof"]
    discovered, disc_errs = _discover_workspace_crates_checked(workspace_dir)
    errors.extend(disc_errs)
    if len(discovered) <= 1:
        return errors

    all_crate_dirs: set[Path] = set()
    for info in discovered.values():
        cdir = info.get("dir")
        if isinstance(cdir, Path):
            try:
                all_crate_dirs.add(cdir.resolve())
            except OSError:
                pass

    dep_fn_ensures: dict[str, dict[str, bool]] = {}
    dep_method_names: dict[str, set[str]] = {}
    for cname, info in discovered.items():
        cdir = info.get("dir")
        if isinstance(cdir, Path):
            ens_map, meth_set, idx_errs = _index_crate_pub_fn_ensures(cdir, other_crate_dirs=all_crate_dirs)
            dep_fn_ensures[cname] = ens_map
            dep_method_names[cname] = meth_set
            errors.extend(idx_errs)

    # Audit EVERY workspace crate that depends on another workspace crate (closing root -> mid -> leaf transitive gaps)
    seen_all_violations: set[tuple[str, str]] = set()
    for caller in sorted(discovered.keys()):
        deps = [str(d) for d in list(discovered[caller].get("deps", [])) if str(d) in dep_fn_ensures]  # type: ignore[arg-type]
        if not deps:
            continue
        if mode == "all":
            for dep in sorted(deps):
                for fn_name, has_ens in sorted(dep_fn_ensures[dep].items()):
                    if not has_ens and (dep, fn_name) not in seen_all_violations:
                        seen_all_violations.add((dep, fn_name))
                        errors.append(
                            f"{APP_NAME}: [policy] call_site_proof=all violation: dependency `{dep}::{fn_name}` lacks non-vacuous ensures"
                        )
        elif mode == "used_functional":
            caller_dir = discovered[caller]["dir"]
            if not isinstance(caller_dir, Path):
                continue
            alias_to_target: dict[str, str] = {}
            for d in deps:
                alias_to_target[d] = d
                alias_to_target[d.replace("-", "_")] = d
            raw_aliases = discovered[caller].get("dep_aliases")
            if isinstance(raw_aliases, dict):
                for alias_k, target_v in raw_aliases.items():
                    if str(target_v) in dep_fn_ensures:
                        alias_to_target[str(alias_k)] = str(target_v)
                        alias_to_target[str(alias_k).replace("-", "_")] = str(target_v)
            called_map, unres_errs = _find_referenced_dep_functions(
                caller_dir,
                alias_to_target,
                dep_fn_ensures,
                dep_method_names=dep_method_names,
                other_crate_dirs=all_crate_dirs,
            )
            errors.extend(unres_errs)
            for dep in sorted(called_map):
                for fn_name in sorted(called_map[dep]):
                    if fn_name in dep_fn_ensures[dep] and not dep_fn_ensures[dep][fn_name]:
                        errors.append(
                            f"{APP_NAME}: [policy] call_site_proof=used_functional violation: "
                            f"crate `{caller}` calls `{dep}::{fn_name}`, which lacks a non-vacuous functional `ensures` clause"
                        )
    return errors
