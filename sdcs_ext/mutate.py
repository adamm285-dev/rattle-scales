"""Layer B: Formal Contract Mutation Testing (scales audit --mutate, SKILL.md:222)."""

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
from runner.os_layer import _is_symlink_or_junction, resolve_system_binary
from runner.workspace_intel import _strip_and_inspect_rt_source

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
    r"\b(?:requires|ensures|always|spec|ghost)(?:\s+(?:ok|err|io))?\s*\{"
)


@dataclass
class Mutant:
    mutant_id: str
    rule: str
    line_no: int
    original_line: str
    mutated_line: str
    mutated_source: str


@dataclass
class MutationResult:
    mutant_id: str
    rule: str
    line_no: int
    status: str  # SURVIVED | KILLED | INCONCLUSIVE_LIMIT | INVALID_MUTANT | BASELINE_FAILED
    exit_code: int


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


def generate_mutants(source: str) -> list[Mutant]:
    """Generate targeted .rt body mutations, excluding spec/contract blocks, comments, and string/char literals."""
    norm_source = source.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm_source.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    masked_lines = _mask_comments_strings_and_spec_blocks(norm_source)
    mutants: list[Mutant] = []
    idx = 0

    for i, line in enumerate(lines):
        code_masked = masked_lines[i] if i < len(masked_lines) else ""
        if not code_masked.strip():
            continue

        for rule_name, pattern, new in MUTATION_RULES:
            m = pattern.search(code_masked)
            if m is not None:
                idx += 1
                mutated_line = line[: m.start()] + new + line[m.end() :]
                new_lines = list(lines)
                new_lines[i] = mutated_line
                mutants.append(
                    Mutant(
                        mutant_id=f"M{idx:03d}",
                        rule=rule_name,
                        line_no=i + 1,
                        original_line=line,
                        mutated_line=mutated_line,
                        mutated_source="\n".join(new_lines) + "\n",
                    )
                )
    return mutants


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
) -> list[MutationResult]:
    """Run baseline + per-mutant theorem checks inside an isolated temp snapshot (never mutating workspace files in-place)."""
    if not validate_cache_target(cache_target):
        raise ValueError(f"scales audit: unsafe mutation cache target rejected: {cache_target!r}")
    if _is_symlink_or_junction(source_path):
        raise ValueError(f"scales audit: refusing symlink mutation target: {source_path}")
    original_bytes = source_path.read_bytes()
    original_text = original_bytes.decode("utf-8")
    mutants = generate_mutants(original_text)
    if not mutants:
        return []

    ws_root = _find_snapshot_root(source_path, workspace_root)
    rel_source = source_path.resolve().relative_to(ws_root)

    with tempfile.TemporaryDirectory(prefix="scales_mut_", ignore_cleanup_errors=True) as td:
        snap_root = Path(td)
        _copy_snapshot_tree(ws_root, snap_root)
        snap_source = snap_root / rel_source
        snap_source.parent.mkdir(parents=True, exist_ok=True)
        snap_source.write_bytes(original_bytes)

        orig_resolved = source_path.resolve()
        effective_cmd: list[str] = []
        for tok in theorem_cmd:
            p_tok = Path(tok)
            if p_tok.is_absolute():
                try:
                    if p_tok.resolve() == orig_resolved:
                        effective_cmd.append(str(snap_source))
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
            snap_source.write_text(m.mutated_source, encoding="utf-8", newline="\n")
            if not safe_purge_cache(cache_target, runner):
                raise RuntimeError(f"scales audit: symlink rejected or failed to purge mutation cache {cache_target!r}")
            rc = runner(effective_cmd)
            results.append(
                MutationResult(
                    mutant_id=m.mutant_id,
                    rule=m.rule,
                    line_no=m.line_no,
                    status=classify_antt_exit_code(rc),
                    exit_code=-1 if rc is None else rc,
                )
            )
    return results
