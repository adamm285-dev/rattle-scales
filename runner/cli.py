"""Thin host process runner for Scales (zero planning/parsing/policy; hardened TCB)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Iterable, TextIO

from runner.os_layer import (
    APP_NAME,
    DEFAULT_WSL_DISTRO,
    cache_gc,
    detect_backend,
    ensure_cache_dir,
    fetch_git_rev,
    get_cache_dir,
    hash_tree as hash_tree,
    scaffold_new_crate,
)

DEFAULT_MEMORY_BUDGET_GB = 48.0
MAX_WIRE_FILE_BYTES = 2 * 1024 * 1024
SAFE_CACHE_RE = re.compile(r"^build/[A-Za-z0-9_./-]+\.cache$")

SCALES_BANNER = (
    "   _____ ______ ___     __     ______ _____\n"
    "  / ___// ____//   |   / /    / ____// ___/\n"
    "  \\__ \\/ /    / /| |  / /    / __/   \\__ \\\n"
    " ___/ / /___ / ___ | / /___ / /___  ___/ /\n"
    "/____/\\____//_/  |_|/_____//_____/ /____/\n"
    "~~~~<><><><><><><><><><><><><><><><><><>:)~\n"
    " 0-axiom builds & spec audits for Rattle\n"
)

STEP_MEMORY_PEAK_GB: dict[str, float] = {
    "contracts": 7.5,
    "theorem": 12.5,
    "typing": 1.1,
    "verdict": 5.0,
    "interface": 1.0,
    "bodies": 1.5,
    "object": 1.5,
    "link": 1.0,
}

STEP_KIND_TAGS: dict[str, int] = {
    "PURGE_CACHE": 0,
    "interface": 1,
    "bodies": 2,
    "object": 3,
    "link": 4,
    "logic": 5,
    "contracts": 6,
    "theorem": 7,
    "typing": 8,
    "verdict": 9,
}


def validate_cache_target(target: str) -> bool:
    if not target or target.startswith("/") or ".." in target.split("/") or ".." in target:
        return False
    return bool(SAFE_CACHE_RE.match(target))


def step_memory_gb(cmd_tokens: list[str]) -> float:
    for tok in cmd_tokens:
        if tok in STEP_MEMORY_PEAK_GB:
            return STEP_MEMORY_PEAK_GB[tok]
    return 1.0


def _infer_exec_kind_tag(tokens: list[str]) -> int:
    for tok in tokens:
        if tok in STEP_KIND_TAGS:
            return STEP_KIND_TAGS[tok]
    return 1


def build_backend_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    use_wsl: bool | None = None,
    backend_override: str | None = None,
) -> list[str]:
    """Wrap cmd for native, WSL2, or Docker (with -v <cwd>:/work -w /work)."""
    backend = backend_override or ("wsl" if use_wsl is True else ("native" if use_wsl is False else detect_backend()))
    if backend == "wsl" and (os.name == "nt" or backend_override == "wsl"):
        return ["wsl", "-d", DEFAULT_WSL_DISTRO, "-u", "root", "--"] + cmd
    if backend == "docker":
        mount_dir = str((cwd or Path.cwd()).resolve())
        return ["docker", "run", "--rm", "-i", "-v", f"{mount_dir}:/work", "-w", "/work", "scales-rattle:latest"] + cmd
    return cmd


def run_host_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    use_wsl: bool | None = None,
    stdin_text: str | None = None,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    full_cmd = build_backend_cmd(cmd, cwd=cwd, use_wsl=use_wsl)
    return subprocess.run(
        full_cmd, cwd=cwd, input=stdin_text, capture_output=capture, text=True, check=False
    )


def prepare_single_file_scratch(rt_file: Path, cache_dir: Path | None = None) -> Path:
    """Create a temporary scratch workspace under SCALES_CACHE_DIR for `scales run/prove <file.rt>`."""
    base = ensure_cache_dir(cache_dir) / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f"single_{rt_file.stem}_", dir=base))
    (scratch / "src").mkdir(parents=True, exist_ok=True)
    shutil.copy2(rt_file, scratch / "src" / "main.rt")
    (scratch / "Scales.toml").write_text(
        f'[package]\nname = "{rt_file.stem}"\nversion = "0.1.0"\nkind = "bin"\n'
        f'root = "src/main.rt"\ntarget = "x86_64-linux"\n',
        encoding="utf-8",
    )
    return scratch


def _read_bounded_utf8(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing symlink workspace input: {path}")
    size = path.stat().st_size
    if size > MAX_WIRE_FILE_BYTES:
        raise ValueError(f"{APP_NAME}: file exceeds wire cap ({size} > {MAX_WIRE_FILE_BYTES}): {path}")
    return path.read_text(encoding="utf-8")


def collect_workspace_wire_stdin(subcommand: str, workspace_dir: Path) -> str:
    """Serialize subcommand + bounded workspace file list + Scales.toml/Scales.lock + specs for core_bin stdin."""
    lines = [f"MODE {subcommand}"]
    # Enumerate regular relative paths (excluding .git/build) so core can enforce is_forbidden_build_hook
    if workspace_dir.is_dir():
        lines.append("BEGIN FILES")
        for p in sorted(workspace_dir.rglob("*")):
            rel = p.relative_to(workspace_dir)
            if any(part in (".git", "build", "target", "__pycache__", ".venv") for part in rel.parts):
                continue
            if p.is_file() and not p.is_symlink():
                lines.append(rel.as_posix())
        lines.append("END FILES")

    for fname in ("Scales.toml", "Scales.lock"):
        p = workspace_dir / fname
        if p.is_file():
            lines.append(f"BEGIN {fname}")
            lines.append(_read_bounded_utf8(p))
            lines.append(f"END {fname}")

    # Stream local specs/*.antt and src/*.rt for canonical contract hashing in core
    for subdir in ("specs", "src"):
        d = workspace_dir / subdir
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file() and not p.is_symlink() and p.suffix in (".antt", ".rt"):
                    rel = p.relative_to(workspace_dir).as_posix()
                    lines.append(f"BEGIN SPEC {rel}")
                    lines.append(_read_bounded_utf8(p))
                    lines.append(f"END SPEC {rel}")
    return "\n".join(lines) + "\n"


def execute_plan(
    plan_lines: Iterable[str],
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
    exec_fn: Callable[[list[str]], int] | None = None,
    transcript_out: list[dict[str, object]] | None = None,
    plan_only: bool = False,
    out_stream: TextIO | None = None,
    cwd: Path | None = None,
    require_ok_sentinel: bool = False,
    require_nonempty_exec: bool = False,
) -> int:
    runner = exec_fn or (lambda cmd: run_host_cmd(cmd, cwd=cwd).returncode)
    out = out_stream or sys.stdout
    cache_absent_for_next = False
    saw_ok = False
    exec_count = 0
    for raw in plan_lines:
        line = raw.strip()
        if not line:
            continue
        if line in ("OK", "CHECK_OK"):
            saw_ok = True
            continue
        if line.startswith("PURGE_CACHE "):
            target = line[len("PURGE_CACHE ") :].strip()
            if not validate_cache_target(target):
                print(f"{APP_NAME}: rejected unsafe PURGE_CACHE target: {target}", file=out)
                return 2
            if plan_only:
                print(f"rm -rf -- {target}", file=out)
                continue
            if runner(["test", "!", "-L", target]) != 0:
                print(f"{APP_NAME}: rejected symlink PURGE_CACHE target: {target}", file=out)
                return 2
            if runner(["rm", "-rf", "--", target]) != 0 or runner(["test", "!", "-e", target]) != 0:
                print(f"{APP_NAME}: failed to purge cache {target}", file=out)
                return 2
            if transcript_out is not None:
                transcript_out.append(
                    {
                        "kind_tag": 0,
                        "argv": ["PURGE_CACHE", target],
                        "exit_code": 0,
                        "cache_absent_before": True,
                        "cache_target": target,
                    }
                )
            cache_absent_for_next = True
        elif line.startswith("EXEC "):
            cmd_str = line[len("EXEC ") :].strip()
            exec_count += 1
            if plan_only:
                print(cmd_str, file=out)
                continue
            tokens = shlex.split(cmd_str)
            needed = step_memory_gb(tokens)
            if needed > memory_budget_gb:
                print(
                    f"{APP_NAME}: step exceeds memory budget ({needed:.1f}GB > {memory_budget_gb:.1f}GB)",
                    file=out,
                )
                return 2
            rc = runner(tokens)
            if transcript_out is not None:
                transcript_out.append(
                    {
                        "kind_tag": _infer_exec_kind_tag(tokens),
                        "argv": tokens,
                        "exit_code": rc,
                        "cache_absent_before": cache_absent_for_next,
                        "cache_target": "",
                    }
                )
            cache_absent_for_next = False
            if rc != 0:
                return rc
        elif line.startswith("PRINT "):
            print(line[len("PRINT ") :], file=out)
        elif line.startswith("ERR "):
            print(f"{APP_NAME} error: {line[len('ERR ') :]}", file=out)
            return 1
        else:
            print(f"{APP_NAME}: unknown core directive: {line}", file=out)
            return 2
    if require_ok_sentinel and not saw_ok:
        print(f"{APP_NAME}: truncated core output (missing OK sentinel)", file=out)
        return 2
    if require_nonempty_exec and exec_count == 0:
        print(f"{APP_NAME}: core planner emitted zero EXEC steps", file=out)
        return 2
    return 0


def format_transcript(records: list[dict[str, object]]) -> str:
    """Serialize unambiguous transcript wire payload for `MODE verify-transcript`."""
    lines = ["MODE verify-transcript"]
    for r in records:
        kind_tag = int(r.get("kind_tag", 1))  # type: ignore[arg-type]
        exit_code = int(r["exit_code"])  # type: ignore[arg-type]
        absent = int(bool(r["cache_absent_before"]))
        argv = list(r["argv"])  # type: ignore[arg-type]
        # Length-safe token framing (replaces spaces inside single argv elements with %20)
        safe_cmd = " ".join(str(tok).replace("%", "%25").replace(" ", "%20") for tok in argv)
        lines.append(f"TRANSCRIPT {kind_tag} {exit_code} {absent} {safe_cmd}")
    lines.append("END TRANSCRIPT")
    return "\n".join(lines) + "\n"


def _format_core_failure(proc: subprocess.CompletedProcess[str]) -> str:
    parts = [p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip()]
    if parts:
        return "\n".join(parts) + "\n"
    return f"{APP_NAME}: core planner exited {proc.returncode}\n"


def run_core_and_execute(
    core_bin: str,
    args: list[str],
    workspace_dir: Path | None = None,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    exec_fn: Callable[[list[str]], int] | None = None,
    plan_only: bool = False,
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
) -> int:
    """Fail closed on non-zero core exit, truncated stdout, empty build plans, or transcript mismatch."""
    ws = workspace_dir or Path.cwd()
    sub = args[0] if args else "check"
    wire_in = collect_workspace_wire_stdin(sub, ws)
    proc = cmd_fn([core_bin] + args, cwd=ws, stdin_text=wire_in, capture=True)
    if proc.returncode != 0:
        sys.stderr.write(_format_core_failure(proc))
        return proc.returncode
    transcript: list[dict[str, object]] = []
    rc = execute_plan(
        proc.stdout.splitlines(),
        memory_budget_gb=memory_budget_gb,
        exec_fn=exec_fn,
        transcript_out=transcript,
        plan_only=plan_only,
        cwd=ws,
        require_ok_sentinel=True,
        require_nonempty_exec=(sub in ("build", "prove", "run") and not plan_only),
    )
    if rc != 0 or plan_only:
        return rc
    if transcript:
        verify = cmd_fn(
            [core_bin, "--verify-transcript"],
            cwd=ws,
            stdin_text=format_transcript(transcript),
            capture=True,
        )
        if verify.returncode != 0:
            sys.stderr.write(_format_core_failure(verify))
            return verify.returncode
    return 0


def _run_strict_core(workspace_dir: Path) -> int:
    antt_core = os.environ.get("ANTT_CORE_BIN", "/root/src/rattle/antt/target/release/antt-core")
    chk = run_host_cmd(
        [antt_core, "--kernel", "both", "--allow-native-ext", "char,nat,string", "build"],
        cwd=workspace_dir,
        capture=False,
    )
    return chk.returncode


def main(argv: list[str] | None = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        if sys.stdout.isatty() and "--agent" not in args and "--json" not in args:
            print(SCALES_BANNER)
        print(f"Usage: {APP_NAME} <new|check|build|prove|run|plan|tree|fetch|vendor|cache|audit> [options]")
        return 0
    sub = args[0]
    if sub == "audit":
        return subprocess.run([sys.executable, "-m", "sdcs_ext.cli"] + args[1:], check=False).returncode
    if sub == "new" and len(args) >= 2:
        scaffold_new_crate(
            args[1],
            Path.cwd(),
            is_bin=("--bin" in args[2:]),
            force=("--force" in args[2:]),
        )
        print(f"{APP_NAME}: created crate {args[1]}")
        return 0
    if sub == "cache" and len(args) >= 2 and args[1] == "gc":
        n = cache_gc()
        print(f"{APP_NAME}: removed {n} cache entries from {get_cache_dir()}")
        return 0
    if sub in ("fetch", "vendor") and len(args) >= 3:
        dest = Path("vendor") if sub == "vendor" else get_cache_dir() / "git"
        tree_hash = args[3] if len(args) >= 4 else None
        fetch_git_rev(args[1], args[2], dest, expected_tree_hash=tree_hash)
        print(f"{APP_NAME}: fetched {args[2]} into {dest}")
        return 0

    # Parse optional --max-mem-gb and --strict-core cleanly for all planner commands
    memory_budget_gb = DEFAULT_MEMORY_BUDGET_GB
    strict_core = False
    clean_rest: list[str] = []
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--strict-core":
            strict_core = True
            i += 1
        elif tok == "--max-mem-gb" and i + 1 < len(args):
            memory_budget_gb = float(args[i + 1])
            i += 2
        else:
            clean_rest.append(tok)
            i += 1

    core_bin = os.environ.get("SCALES_CORE_BIN", "/root/src/scales/core/build/scales_core")
    if sub in ("run", "prove") and clean_rest and clean_rest[0].endswith(".rt"):
        scratch = prepare_single_file_scratch(Path(clean_rest[0]))
        try:
            rc = run_core_and_execute(
                core_bin,
                [sub] + clean_rest[1:],
                workspace_dir=scratch,
                memory_budget_gb=memory_budget_gb,
            )
            if rc != 0:
                return rc
            return _run_strict_core(scratch) if (sub == "prove" and strict_core) else 0
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    rc = run_core_and_execute(
        core_bin,
        [sub] + clean_rest,
        plan_only=(sub == "plan"),
        memory_budget_gb=memory_budget_gb,
    )
    if rc != 0:
        return rc
    if sub == "prove" and strict_core:
        return _run_strict_core(Path.cwd())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
