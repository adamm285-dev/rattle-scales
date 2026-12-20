"""Layer B: Formal Contract Mutation Testing (scales audit --mutate, SKILL.md:222)."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from runner.cli import build_backend_cmd, safe_purge_cache, validate_cache_target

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

SPEC_BLOCK_START_RE = re.compile(r"^\s*(?:requires|ensures|ghost)\b")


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
    status: str  # SURVIVED | KILLED | INCONCLUSIVE_LIMIT | INVALID_MUTANT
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


def _mask_comments_and_strings(lines: list[str]) -> list[str]:
    """Replace /* ... */ block comments, // inline comments, and string literals with exact-length spaces."""
    masked: list[str] = []
    in_block = False
    for line in lines:
        out: list[str] = []
        n = len(line)
        i = 0
        in_dq = False
        esc = False
        while i < n:
            ch = line[i]
            if in_block:
                if i + 1 < n and ch == "*" and line[i + 1] == "/":
                    out.extend((" ", " "))
                    in_block = False
                    i += 2
                else:
                    out.append(" ")
                    i += 1
            elif in_dq:
                out.append(" ")
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
                i += 1
            else:
                if i + 1 < n and ch == "/" and line[i + 1] == "*":
                    out.extend((" ", " "))
                    in_block = True
                    i += 2
                elif i + 1 < n and ch == "/" and line[i + 1] == "/":
                    out.extend([" "] * (n - i))
                    break
                elif ch == '"':
                    in_dq = True
                    out.append(" ")
                    i += 1
                else:
                    out.append(ch)
                    i += 1
        masked.append("".join(out))
    return masked


def generate_mutants(source: str) -> list[Mutant]:
    """Generate targeted .rt body mutations, excluding requires/ensures/ghost blocks, comments, and string literals."""
    lines = source.splitlines()
    masked_lines = _mask_comments_and_strings(lines)
    mutants: list[Mutant] = []
    idx = 0
    in_spec_block = False
    spec_brace_depth = 0

    for i, line in enumerate(lines):
        code_masked = masked_lines[i]
        opens = code_masked.count("{")
        closes = code_masked.count("}")

        if in_spec_block:
            spec_brace_depth += opens - closes
            if spec_brace_depth <= 0:
                in_spec_block = False
                spec_brace_depth = 0
            continue

        if SPEC_BLOCK_START_RE.match(code_masked):
            depth = opens - closes
            if depth > 0 or opens == 0:
                in_spec_block = True
                spec_brace_depth = max(depth, 0)
            continue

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


def _default_exec(cmd: list[str], use_wsl: bool | None = None, timeout_s: int = 120) -> int | None:
    full_cmd = build_backend_cmd(cmd, use_wsl=use_wsl)
    try:
        return subprocess.run(full_cmd, timeout=timeout_s, check=False).returncode
    except subprocess.TimeoutExpired:
        return None


def run_mutation_audit(
    source_path: Path,
    theorem_cmd: list[str],
    cache_target: str,
    exec_fn: Callable[[list[str]], int | None] | None = None,
    use_wsl: bool | None = None,
) -> list[MutationResult]:
    """Run rattle theorem over each mutant with LF writes, exact-byte restore, and symlink-safe cache purge."""
    if not validate_cache_target(cache_target):
        raise ValueError(f"scales audit: unsafe mutation cache target rejected: {cache_target!r}")
    runner = exec_fn or (lambda cmd: _default_exec(cmd, use_wsl=use_wsl))
    original_bytes = source_path.read_bytes()
    original_text = original_bytes.decode("utf-8")
    mutants = generate_mutants(original_text)
    results: list[MutationResult] = []
    try:
        for m in mutants:
            source_path.write_text(m.mutated_source, encoding="utf-8", newline="\n")
            if not safe_purge_cache(cache_target, runner):
                raise RuntimeError(f"scales audit: symlink rejected or failed to purge mutation cache {cache_target!r}")
            rc = runner(theorem_cmd)
            results.append(
                MutationResult(
                    mutant_id=m.mutant_id,
                    rule=m.rule,
                    line_no=m.line_no,
                    status=classify_antt_exit_code(rc),
                    exit_code=-1 if rc is None else rc,
                )
            )
    finally:
        source_path.write_bytes(original_bytes)
    return results
