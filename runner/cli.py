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
from typing import Callable, Iterable

from runner.os_layer import (
    APP_NAME,
    DEFAULT_WSL_DISTRO,
    cache_gc,
    detect_backend,
    fetch_git_rev,
    get_cache_dir,
    hash_tree,
    scaffold_new_crate,
)

DEFAULT_MEMORY_BUDGET_GB = 48.0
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


def validate_cache_target(target: str) -> bool:
    if not target or target.startswith("/") or ".." in target.split("/") or ".." in target:
        return False
    return bool(SAFE_CACHE_RE.match(target))


def step_memory_gb(cmd_tokens: list[str]) -> float:
    for tok in cmd_tokens:
        if tok in STEP_MEMORY_PEAK_GB:
            return STEP_MEMORY_PEAK_GB[tok]
    return 1.0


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
    base = (cache_dir or get_cache_dir()) / "scratch"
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


def collect_workspace_wire_stdin(subcommand: str, workspace_dir: Path) -> str:
    """Serialize subcommand + raw Scales.toml/Scales.lock bytes for core_bin stdin (zero parsing)."""
    lines = [f"MODE {subcommand}"]
    for fname in ("Scales.toml", "Scales.lock"):
        p = workspace_dir / fname
        if p.is_file():
            lines.append(f"BEGIN {fname}")
            lines.append(p.read_text(encoding="utf-8"))
            lines.append(f"END {fname}")
    return "\n".join(lines) + "\n"


def execute_plan(
    plan_lines: Iterable[str],
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
    exec_fn: Callable[[list[str]], int] | None = None,
    transcript_out: list[dict[str, object]] | None = None,
    plan_only: bool = False,
    out_stream=None,
) -> int:
    runner = exec_fn or (lambda cmd: run_host_cmd(cmd).returncode)
    out = out_stream or sys.stdout
    cache_absent_for_next = False
    for raw in plan_lines:
        line = raw.strip()
        if not line or line == "OK":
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
            cache_absent_for_next = True
        elif line.startswith("EXEC "):
            cmd_str = line[len("EXEC ") :].strip()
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
                        "argv": tokens,
                        "exit_code": rc,
                        "cache_absent_before": cache_absent_for_next,
                        "output_sha256": "",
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
    return 0


def format_transcript(records: list[dict[str, object]]) -> str:
    return "\n".join(
        f"TRANSCRIPT {r['exit_code']} {int(bool(r['cache_absent_before']))} {' '.join(r['argv'])}"  # type: ignore[arg-type]
        for r in records
    )


def run_core_and_execute(
    core_bin: str,
    args: list[str],
    workspace_dir: Path | None = None,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    exec_fn: Callable[[list[str]], int] | None = None,
    plan_only: bool = False,
) -> int:
    """Fail closed on any non-zero core exit; pass serialized workspace wire payload on stdin."""
    ws = workspace_dir or Path.cwd()
    wire_in = collect_workspace_wire_stdin(args[0] if args else "check", ws)
    proc = cmd_fn([core_bin] + args, stdin_text=wire_in, capture=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr or f"{APP_NAME}: core planner exited {proc.returncode}\n")
        return proc.returncode
    transcript: list[dict[str, object]] = []
    rc = execute_plan(
        proc.stdout.splitlines(),
        exec_fn=exec_fn,
        transcript_out=transcript,
        plan_only=plan_only,
    )
    if rc != 0 or plan_only:
        return rc
    if transcript:
        verify = cmd_fn(
            [core_bin, "--verify-transcript"],
            stdin_text=format_transcript(transcript),
            capture=True,
        )
        if verify.returncode != 0:
            sys.stderr.write(verify.stderr or f"{APP_NAME}: transcript verification failed\n")
            return verify.returncode
    return 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        if sys.stdout.isatty() and "--agent" not in args and "--json" not in args:
            print(SCALES_BANNER)
        print(f"Usage: {APP_NAME} <new|check|build|prove|run|plan|tree|fetch|vendor|cache|audit> [options]")
        return 0
    sub = args[0]
    if sub == "audit":
        return subprocess.run([sys.executable, "-m", "sdcs_ext.cli"] + args[1:], check=False).returncode
    if sub == "new" and len(args) >= 2:
        scaffold_new_crate(args[1], Path.cwd(), is_bin=("--bin" in args[2:]))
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
    core_bin = os.environ.get("SCALES_CORE_BIN", "/root/src/scales/core/build/scales_core")
    if sub in ("run", "prove") and len(args) >= 2 and args[1].endswith(".rt"):
        scratch = prepare_single_file_scratch(Path(args[1]))
        try:
            return run_core_and_execute(core_bin, [sub], workspace_dir=scratch)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    if sub == "prove" and "--strict-core" in args[1:]:
        core_args = [a for a in args[1:] if a != "--strict-core"]
        rc = run_core_and_execute(core_bin, ["prove"] + core_args)
        if rc != 0:
            return rc
        antt_core = os.environ.get("ANTT_CORE_BIN", "/root/src/rattle/antt/target/release/antt-core")
        chk = run_host_cmd([antt_core, "--kernel", "both", "build"], capture=False)
        return chk.returncode
    return run_core_and_execute(core_bin, args, plan_only=(sub == "plan"))


if __name__ == "__main__":
    raise SystemExit(main())
