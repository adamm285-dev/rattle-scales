"""Gate-D AnTT proof-error distiller (--agent / --json)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from runner.workspace_intel import find_lemma_hints_for_log

GOAL_RE = re.compile(r"^\s*goal\s+([^\s:]+)\s*:?(.*)$")
ERROR_RE = re.compile(r"^(error(?:\[[^\]]+\])?:.*)$")
COUNTEREX_RE = re.compile(r"(?:counterexample|falsified|breaks? with)\s*:?\s*(.+)$", re.IGNORECASE)
MISSING_RE = re.compile(r"(?:missing|does not follow|unsolved)\s*:?\s*(.+)$", re.IGNORECASE)


@dataclass
class DistilledReport:
    status: str
    error_count: int
    open_goals: list[str] = field(default_factory=list)
    missing_facts: list[str] = field(default_factory=list)
    counterexamples: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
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
        for m in self.missing_facts[:5]:
            lines.append(f"  missing: {m}")
        for c in self.counterexamples[:5]:
            lines.append(f"  counterexample: {c}")
        for h in self.lemma_hints[:5]:
            lines.append(f"  hint: {h}")
        return "\n".join(lines)


def distill_antt_log(
    raw_log: str,
    archive_path: Path,
    workspace_dir: Path | None = None,
) -> DistilledReport:
    """Archive 100% of raw AnTT output to disk and emit a compact structured schema with optional lemma hints."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    archive_path.write_text(raw_log, encoding="utf-8")

    errors: list[str] = []
    goals: list[str] = []
    missing: list[str] = []
    counterexamples: list[str] = []

    for line in raw_log.splitlines():
        if m := ERROR_RE.match(line.strip()):
            errors.append(m.group(1).strip())
        if m := GOAL_RE.match(line):
            goals.append(f"{m.group(1)} {m.group(2)}".strip())
        if m := COUNTEREX_RE.search(line):
            counterexamples.append(m.group(1).strip())
        if m := MISSING_RE.search(line):
            missing.append(m.group(1).strip())

    status = "PASS" if not errors and not goals else "FAIL"
    hints = (
        find_lemma_hints_for_log(workspace_dir, goals, missing, errors, limit=5)
        if (status == "FAIL" and workspace_dir is not None)
        else []
    )
    return DistilledReport(
        status=status,
        error_count=len(errors),
        open_goals=goals,
        missing_facts=missing,
        counterexamples=counterexamples,
        errors=errors[:10],
        lemma_hints=hints,
        archive_path=str(archive_path),
    )
