"""Layer B: Formal Contract Mutation Testing (scales audit --mutate, SKILL.md:222)."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from runner.cli import validate_cache_target

MUTATION_RULES: list[tuple[str, str, str]] = [
    ("flip_lt_to_le", " < ", " <= "),
    ("flip_le_to_lt", " <= ", " < "),
    ("flip_gt_to_ge", " > ", " >= "),
    ("flip_ge_to_gt", " >= ", " > "),
    ("flip_eq_to_ne", " == ", " != "),
    ("flip_ne_to_eq", " != ", " == "),
    ("flip_add_to_sub", " + ", " - "),
    ("flip_sub_to_add", " - ", " + "),
    ("flip_floor_to_ceil", "floor", "ceil"),
    ("flip_ceil_to_floor", "ceil", "floor"),
]

SPEC_BLOCK_START_RE = re.compile(r"^\s*(?:requires|ensures|ghost)\b")
STRING_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"')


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


def _strip_strings(line: str) -> str:
    return STRING_LIT_RE.sub(lambda m: " " * len(m.group(0)), line)


def generate_mutants(source: str) -> list[Mutant]:
    """Generate targeted .rt body mutations, excluding multi-line requires/ensures/ghost blocks and string literals."""
    lines = source.splitlines()
    mutants: list[Mutant] = []
    idx = 0
    in_spec_block = False
    spec_brace_depth = 0

    for i, line in enumerate(lines):
        stripped = line.strip()
        code_no_strings = _strip_strings(line)
        opens = code_no_strings.count("{")
        closes = code_no_strings.count("}")

        if in_spec_block:
            spec_brace_depth += opens - closes
            if spec_brace_depth <= 0:
                in_spec_block = False
                spec_brace_depth = 0
            continue

        if SPEC_BLOCK_START_RE.match(line):
            depth = opens - closes
            if depth > 0 or opens == 0:
                in_spec_block = True
                spec_brace_depth = max(depth, 0)
            continue

        if not stripped or stripped.startswith("//"):
            continue

        for rule_name, old, new in MUTATION_RULES:
            pos = code_no_strings.find(old)
            if pos != -1:
                idx += 1
                mutated_line = line[:pos] + new + line[pos + len(old) :]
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


def _default_exec(cmd: list[str], use_wsl: bool = False, timeout_s: int = 120) -> int | None:
    full_cmd = ["wsl", "-d", "rattle-ubuntu", "-u", "root", "--"] + cmd if use_wsl and os.name == "nt" else cmd
    try:
        return subprocess.run(full_cmd, timeout=timeout_s, check=False).returncode
    except subprocess.TimeoutExpired:
        return None


def run_mutation_audit(
    source_path: Path,
    theorem_cmd: list[str],
    cache_target: str,
    exec_fn: Callable[[list[str]], int | None] | None = None,
    use_wsl: bool = False,
) -> list[MutationResult]:
    """Run rattle theorem over each mutant with validated cache purge and honest exit classification."""
    if not validate_cache_target(cache_target):
        raise ValueError(f"scales audit: unsafe mutation cache target rejected: {cache_target!r}")
    runner = exec_fn or (lambda cmd: _default_exec(cmd, use_wsl=use_wsl))
    original = source_path.read_text(encoding="utf-8")
    mutants = generate_mutants(original)
    results: list[MutationResult] = []
    try:
        for m in mutants:
            source_path.write_text(m.mutated_source, encoding="utf-8")
            purge_rc = runner(["rm", "-rf", "--", cache_target])
            if purge_rc != 0:
                raise RuntimeError(f"scales audit: failed to purge mutation cache {cache_target!r}")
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
        source_path.write_text(original, encoding="utf-8")
    return results
