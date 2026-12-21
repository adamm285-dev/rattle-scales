"""Gate-D AnTT proof-error distiller (--agent / --json)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from runner.os_layer import _is_symlink_or_junction
from runner.workspace_intel import find_lemma_hints_for_log

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
GOAL_RE = re.compile(r"^\s*goal\s+([^\s:]+)\s*:?(.*)$")
ERROR_RE = re.compile(
    r"^((?:[^\n:]+:\d+(?::\d+)?:\s*)?error(?:\[[^\]]+\])?\s*:.*|.*\b(?:Killed|Segmentation fault|Aborted|Bus error|FATAL|panicked at|has overflowed its stack|Out of memory|OOM|memory allocation of \d+ bytes failed|terminate called|std::bad_alloc|SIGSEGV|SIGABRT|SIGKILL)\b.*)$",
    re.IGNORECASE,
)
COUNTEREX_RE = re.compile(r"(?:counterexample|falsified|breaks? with)\s*:?\s*(.+)$", re.IGNORECASE)
KNOWN_ARGS_RE = re.compile(r"(known\.args\.[A-Za-z0-9_.]+\s*(?:=|≡|==|:)\s*[^\n,;]+)")
EXPECTED_TYPE_RE = re.compile(r"^\s*expected(?:\s+type)?\s*:\s*(.+)$", re.IGNORECASE)
FOUND_TYPE_RE = re.compile(r"^\s*(?:found|got|actual)(?:\s+type)?\s*:\s*(.+)$", re.IGNORECASE)
MISSING_RE = re.compile(r"(?:missing|does not follow|unsolved)\s*:?\s*(.+)$", re.IGNORECASE)
LOOP_FIELD_RE = re.compile(r"\b(?:loop-[A-Za-z0-9_-]+|[A-Za-z][A-Za-z0-9_]*-end|(?:now|old)\.[A-Za-z_][A-Za-z0-9_?'\-]*)\b")

_OBLIGATION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:.+?-)?loop-(.+?)-init$"), "loop invariant base case for `{0}` failed before entry"),
    (re.compile(r"^(?:.+?-)?loop-(.+?)-preserved$"), "loop invariant step for `{0}` failed across iteration"),
    (re.compile(r"^(?:.+?-)?loop-(.+?)-(?:smaller|measure)$"), "loop termination measure for `{0}` did not strictly decrease"),
    (re.compile(r"^(?:.+?-)?loop-(.+?)-(?:bounded|finite|settled)$"), "loop bound/finiteness obligation for `{0}` failed"),
    (re.compile(r"^(?:.+?-)?in_bounds-(.+)$"), "slice or array index bounds check on `{0}` not proved"),
    (re.compile(r"^(?:.+?-)?overflow_([A-Za-z0-9_]+)-(.+)$"), "arithmetic overflow check (`{0}`) on `{1}` not proved"),
    (re.compile(r"^(?:.+?-)?nonzero_div-(.+)$"), "non-zero divisor check on `{0}` not proved"),
    (re.compile(r"^(?:.+?-)?not_nan_([A-Za-z0-9_]+)-(.+)$"), "floating-point NaN guard (`{0}`) on `{1}` not proved"),
    (re.compile(r"^(?:.+?-)?cast-(.+)$"), "numeric narrowing cast bounds check on `{0}` not proved"),
    (re.compile(r"^(?:.+?-)?invariant_of-(.+)$"), "type invariant obligation on `{0}` failed"),
    (re.compile(r"^(?:.+?-)?returns-(?:.*-)?clause-(.+)$"), "postcondition (`ensures`) clause `{0}` not proved"),
    (re.compile(r"^(.+?)-requires-clause-(.+)$"), "callee `{0}` precondition (`requires`) clause `{1}` not established"),
)
CRLF_ERR_RE = re.compile(r"U\+000D|unexpected\s+['\"]?\\r['\"]?|carriage return", re.IGNORECASE)
HOLES_PRESENT_RE = re.compile(r"\b[1-9]\d*\s+with\s+holes\b", re.IGNORECASE)
EPHEMERAL_TMP_RE = re.compile(r"(?:/tmp/scales_[A-Za-z0-9_]+|[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Temp\\scales_[A-Za-z0-9_]+)")


def decode_obligation_label(goal_entry: str) -> str | None:
    """Translate a compiler-generated AnTT goal identifier into a concise 1-line explanation."""
    head = goal_entry.strip().split()[0].rstrip(",:") if goal_entry.strip() else ""
    if not head:
        return None
    norm = head.removesuffix("-goal")
    for pat, template in _OBLIGATION_PATTERNS:
        m = pat.match(norm)
        if m:
            return template.format(*m.groups())
    if norm.endswith("-returns") or norm == "returns":
        return "function postcondition (`ensures`) not proved"
    if "-requires-" in norm:
        callee = norm.split("-requires-", 1)[0]
        return f"callee `{callee}` precondition (`requires`) not established"
    return None


def _extract_loop_record_fields(raw_log: str, limit: int = 10) -> list[str]:
    seen: set[str] = set()
    fields: list[str] = []
    for tok in LOOP_FIELD_RE.findall(raw_log):
        if tok not in seen:
            seen.add(tok)
            fields.append(tok)
            if len(fields) >= limit:
                break
    return fields


def _derive_tactic_hints(raw_log: str) -> list[str]:
    hints: list[str] = []
    if "TacticRefused" in raw_log and "first_of" in raw_log:
        hints.append(
            "TacticRefused inside first_of: first_of rejects plain proof terms (such as subst) and explicit rw continuations; unwrap the working branch directly."
        )
    if CRLF_ERR_RE.search(raw_log):
        hints.append("AnTT rejects CRLF (U+000D) line endings; convert .antt and .rt files to LF.")
    if "PartPasses" in raw_log and "false" in raw_log:
        hints.append(
            "rattle typing PartPasses returned false: check for missing --contracts <dep>.contracts flags "
            "(including transitive stdlib contracts) first; only split functions or raise --max-type-depth "
            "if all dependency contracts are already wired."
        )
    return hints


@dataclass
class DistilledReport:
    status: str
    error_count: int
    open_goals: list[str] = field(default_factory=list)
    decoded_goals: list[str] = field(default_factory=list)
    missing_facts: list[str] = field(default_factory=list)
    counterexamples: list[str] = field(default_factory=list)
    type_mismatches: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    loop_fields: list[str] = field(default_factory=list)
    tactic_hints: list[str] = field(default_factory=list)
    lemma_hints: list[str] = field(default_factory=list)
    archive_path: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    def to_agent_summary(self) -> str:
        lines = [
            f"[GATE-D] status={self.status} errors={self.error_count} goals={len(self.open_goals)}",
            f"archive={self.archive_path}",
        ]
        for g in self.open_goals[:5]:
            lines.append(f"  goal: {g}")
        for dg in self.decoded_goals[:5]:
            lines.append(f"  decoded: {dg}")
        for m in self.missing_facts[:5]:
            lines.append(f"  missing: {m}")
        for c in self.counterexamples[:5]:
            lines.append(f"  counterexample: {c}")
        for tm in self.type_mismatches[:5]:
            lines.append(f"  type_mismatch: {tm}")
        if self.loop_fields:
            lines.append(f"  loop_fields: {', '.join(self.loop_fields[:8])}")
        for th in self.tactic_hints[:3]:
            lines.append(f"  tactic_hint: {th}")
        for h in self.lemma_hints[:5]:
            lines.append(f"  hint: {h}")
        return "\n".join(lines)


def _validate_archive_path(archive_path: Path, workspace_dir: Path | None = None) -> None:
    """Reject symlinks or Windows junctions at the archive leaf or any ancestor beneath the base directory."""
    norm = Path(archive_path)
    if _is_symlink_or_junction(norm):
        raise ValueError(f"scales audit: refusing symlink or junction archive path: {archive_path}")
    base = workspace_dir if workspace_dir is not None else Path.cwd()
    cur = norm.parent
    checked: set[Path] = set()
    # Walk upward checking parent dirs up to base (or up to 6 levels for absolute paths outside base)
    for _ in range(16):
        if cur in checked or cur == cur.parent:
            break
        checked.add(cur)
        if _is_symlink_or_junction(cur):
            raise ValueError(f"scales audit: refusing symlink or junction archive parent directory: {cur}")
        if cur == base:
            break
        cur = cur.parent


def distill_antt_log(
    raw_log: str,
    archive_path: Path,
    workspace_dir: Path | None = None,
    *,
    exit_code: int | None = None,
) -> DistilledReport:
    """Archive 100% of raw AnTT output to disk and emit a compact structured schema with decoded goals and hints."""
    _validate_archive_path(archive_path, workspace_dir=workspace_dir)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    if _is_symlink_or_junction(archive_path.parent) or _is_symlink_or_junction(archive_path):
        raise ValueError(f"scales audit: refusing symlink or junction archive destination: {archive_path}")
    archive_path.write_text(raw_log, encoding="utf-8", newline="\n")

    errors: list[str] = []
    goals: list[str] = []
    decoded_goals: list[str] = []
    missing: list[str] = []
    counterexamples: list[str] = []
    seen_ce: set[str] = set()
    type_mismatches: list[str] = []
    pending_expected: str | None = None

    clean_log = ANSI_ESCAPE_RE.sub("", raw_log)

    if exit_code is not None and exit_code != 0:
        errors.append(f"prover exited with non-zero status {exit_code}")
    if not clean_log.strip():
        errors.append("empty prover log (refusing fail-open PASS)")
    if HOLES_PRESENT_RE.search(clean_log):
        errors.append("prover summary reports unresolved proof holes (refusing fail-open PASS)")

    for line in clean_log.split("\n"):
        clean_line = EPHEMERAL_TMP_RE.sub("<work>", line.rstrip("\r"))
        if m := ERROR_RE.match(clean_line.strip()):
            errors.append(m.group(1).strip())
        if m := GOAL_RE.match(clean_line):
            entry = f"{m.group(1)} {m.group(2)}".strip()
            goals.append(entry)
            meaning = decode_obligation_label(entry)
            if meaning:
                decoded_goals.append(f"{m.group(1).rstrip(',:')}: {meaning}")
        if m := COUNTEREX_RE.search(clean_line):
            item = m.group(1).strip()
            if item and item not in seen_ce:
                seen_ce.add(item)
                counterexamples.append(item)
        for km in KNOWN_ARGS_RE.finditer(clean_line):
            item = km.group(1).strip()
            if item and item not in seen_ce:
                seen_ce.add(item)
                counterexamples.append(item)
        if m := EXPECTED_TYPE_RE.match(clean_line):
            pending_expected = m.group(1).strip()
        elif pending_expected is not None and (m := FOUND_TYPE_RE.match(clean_line)):
            type_mismatches.append(f"expected `{pending_expected}`, found `{m.group(1).strip()}`")
            pending_expected = None
        if m := MISSING_RE.search(clean_line):
            missing.append(m.group(1).strip())

    status = (
        "PASS"
        if (clean_log.strip() and not errors and not goals and not counterexamples and not missing and not type_mismatches)
        else "FAIL"
    )
    loop_fields = _extract_loop_record_fields(clean_log) if status == "FAIL" else []
    tactic_hints = _derive_tactic_hints(clean_log) if status == "FAIL" else []
    hints = (
        find_lemma_hints_for_log(workspace_dir, goals, missing, errors, limit=5)
        if (status == "FAIL" and workspace_dir is not None)
        else []
    )
    return DistilledReport(
        status=status,
        error_count=len(errors),
        open_goals=goals,
        decoded_goals=decoded_goals,
        missing_facts=missing,
        counterexamples=counterexamples,
        type_mismatches=type_mismatches[:8],
        errors=errors[:10],
        loop_fields=loop_fields,
        tactic_hints=tactic_hints,
        lemma_hints=hints,
        archive_path=str(archive_path),
    )
