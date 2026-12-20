"""Thin host process runner for Scales (zero planning/parsing/policy; hardened TCB)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TextIO

from runner.os_layer import (
    APP_NAME,
    DEFAULT_WSL_DISTRO,
    SAFE_CRATE_RE,
    cache_gc,
    detect_backend,
    ensure_cache_dir,
    fetch_git_rev,
    get_cache_dir,
    hash_tree,  # noqa: F401
    scaffold_new_crate,
    walk_workspace_files,
)

DEFAULT_MEMORY_BUDGET_GB = 48.0
MAX_WIRE_FILE_BYTES = 2 * 1024 * 1024
SAFE_CACHE_RE = re.compile(r"^build/[A-Za-z0-9_./-]+\.cache$")
FORBIDDEN_EXEC_FLAGS = frozenset({"--axiom", "--axioms"})
SHELL_META_CHARS = frozenset({";", "|", "&", "$", "`", "\n", "\r", "\0"})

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


def cache_ancestor_prefixes(target: str) -> list[str]:
    """Return every path prefix from top directory down to leaf target (e.g. ['build', 'build/a.cache'])."""
    parts = [p for p in target.split("/") if p]
    return ["/".join(parts[: idx + 1]) for idx in range(len(parts))]


def safe_purge_cache(target: str, runner: Callable[[list[str]], int | None]) -> bool:
    """Reject unsafe targets and ANY symlink along ancestor or leaf components before rm -rf."""
    if not validate_cache_target(target):
        return False
    for prefix in cache_ancestor_prefixes(target):
        if runner(["test", "!", "-L", prefix]) != 0:
            return False
    if runner(["rm", "-rf", "--", target]) != 0:
        return False
    return runner(["test", "!", "-e", target]) == 0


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


def _extract_crate_name_from_exec(tokens: list[str]) -> str:
    for idx, tok in enumerate(tokens):
        if tok == "--crate-name" and idx + 1 < len(tokens):
            return tokens[idx + 1]
    return "0"


def _extract_crate_name_from_cache(target: str) -> str:
    leaf = target.split("/")[-1]
    for suffix in (".contracts.cache", ".theorem.cache", ".typing.cache", ".verdict.cache", ".cache"):
        if leaf.endswith(suffix):
            return leaf[: -len(suffix)]
    return "0"


def _validate_exec_tokens(tokens: list[str], allow_unproved: bool = True) -> str | None:
    if not tokens:
        return "empty EXEC command"
    if tokens[0] != "rattle":
        return f"disallowed EXEC binary: {tokens[0]!r}"
    for tok in tokens:
        if any(ch in tok for ch in SHELL_META_CHARS):
            return f"shell metacharacter in EXEC token: {tok!r}"
        if tok in FORBIDDEN_EXEC_FLAGS or any(tok.startswith(f + "=") for f in FORBIDDEN_EXEC_FLAGS):
            return f"disallowed flag in EXEC command: {tok!r}"
        if not allow_unproved and tok == "--unproved":
            return "disallowed --unproved flag in proved execution mode"
    return None


def build_backend_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    use_wsl: bool | None = None,
    backend_override: str | None = None,
) -> list[str]:
    """Wrap cmd for native, WSL2 (`-e` direct exec, never shell), or Docker (with -v <cwd>:/work -w /work)."""
    backend = backend_override or ("wsl" if use_wsl is True else ("native" if use_wsl is False else detect_backend()))
    if backend == "wsl" and (os.name == "nt" or backend_override == "wsl"):
        return ["wsl", "-d", DEFAULT_WSL_DISTRO, "-u", "root", "-e"] + cmd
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


def _sanitize_crate_name(stem: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"c_{cleaned}" if cleaned else "c_single"
    if not SAFE_CRATE_RE.match(cleaned):
        cleaned = "c_single"
    return cleaned


def prepare_single_file_scratch(rt_file: Path, cache_dir: Path | None = None) -> Path:
    """Create a temporary LF-clean scratch workspace under SCALES_CACHE_DIR for `scales run/prove <file.rt>`."""
    crate_name = _sanitize_crate_name(rt_file.stem)
    base = ensure_cache_dir(cache_dir) / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f"single_{crate_name}_", dir=base))
    (scratch / "src").mkdir(parents=True, exist_ok=True)
    src_text = _read_bounded_utf8(rt_file)
    (scratch / "src" / "main.rt").write_text(src_text, encoding="utf-8", newline="\n")
    (scratch / "Scales.toml").write_text(
        f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nkind = "bin"\n'
        f'root = "src/main.rt"\ntarget = "x86_64-linux"\n',
        encoding="utf-8",
        newline="\n",
    )
    return scratch


def _read_bounded_utf8(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing symlink workspace input: {path}")
    size = path.stat().st_size
    if size > MAX_WIRE_FILE_BYTES:
        raise ValueError(f"{APP_NAME}: file exceeds wire cap ({size} > {MAX_WIRE_FILE_BYTES}): {path}")
    return path.read_text(encoding="utf-8")


def _append_frame(out: list[str], kind: str, payload_lines: list[str], meta: str = "") -> None:
    hdr = f"FRAME {kind} {len(payload_lines)}" + (f" {meta}" if meta else "")
    out.append(hdr)
    out.extend(payload_lines)


def _split_wire_lines(text: str) -> list[str]:
    if not text:
        return []
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def collect_workspace_frames(workspace_dir: Path) -> list[str]:
    """Build unforgeable length-prefixed FRAME lines for FILES, MANIFEST, LOCK, and SPEC files."""
    out: list[str] = []
    files = walk_workspace_files(workspace_dir) if workspace_dir.is_dir() else []
    rel_paths: list[str] = []
    for rel, _ in files:
        if any(ch in rel for ch in ("\n", "\r", "\0")):
            raise ValueError(f"{APP_NAME}: refusing filename with control/newline byte: {rel!r}")
        rel_paths.append(rel)
    _append_frame(out, "FILES", rel_paths)

    manifest_path = workspace_dir / "Scales.toml"
    if manifest_path.exists():
        _append_frame(out, "MANIFEST", _split_wire_lines(_read_bounded_utf8(manifest_path)))

    lock_path = workspace_dir / "Scales.lock"
    if lock_path.exists():
        _append_frame(out, "LOCK", _split_wire_lines(_read_bounded_utf8(lock_path)))

    for rel, p in files:
        if p.suffix in (".antt", ".rt") and not any(ch.isspace() for ch in rel):
            _append_frame(out, "SPEC", _split_wire_lines(_read_bounded_utf8(p)), meta=rel)
    return out


def collect_workspace_wire_stdin(subcommand: str, workspace_dir: Path) -> str:
    """Serialize MODE + length-prefixed workspace frames for scales_cli stdin."""
    lines = [f"MODE {subcommand}"] + collect_workspace_frames(workspace_dir)
    return "\n".join(lines) + "\n"


def _resolve_live_rattle_argv(tokens: list[str]) -> list[str]:
    """Resolve `rattle` executable path when running live host commands."""
    if not tokens or tokens[0] != "rattle":
        return tokens
    rattle_bin = os.environ.get("RATTLE_BIN", "/root/src/rattle/rattle/build/rattle")
    resolved = [rattle_bin] + tokens[1:]
    # If a standard library/logic args file is explicitly configured for zero-Bazel runs, splice its flags
    logic_args_env = os.environ.get("SCALES_RATTLE_EXTRA_ARGS", "").strip()
    if logic_args_env:
        extra = shlex.split(logic_args_env)
        if len(resolved) >= 2:
            resolved = resolved[:2] + extra + resolved[2:]
    return resolved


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
    allow_unproved: bool = True,
) -> int:
    out = out_stream or sys.stdout
    if not math.isfinite(memory_budget_gb) or memory_budget_gb <= 0:
        print(f"{APP_NAME}: invalid memory budget: {memory_budget_gb}", file=out)
        return 2
    ws = cwd or Path.cwd()
    runner = exec_fn or (lambda cmd: run_host_cmd(_resolve_live_rattle_argv(cmd), cwd=ws).returncode)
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
            if not safe_purge_cache(target, runner):
                print(f"{APP_NAME}: rejected symlink or failed to purge cache {target}", file=out)
                return 2
            if transcript_out is not None:
                transcript_out.append(
                    {
                        "kind_tag": 0,
                        "crate_name": _extract_crate_name_from_cache(target),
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
            try:
                tokens = shlex.split(cmd_str)
            except ValueError as exc:
                print(f"{APP_NAME}: malformed EXEC command ({exc}): {cmd_str}", file=out)
                return 2
            err = _validate_exec_tokens(tokens, allow_unproved=allow_unproved)
            if err:
                print(f"{APP_NAME}: rejected EXEC command ({err})", file=out)
                return 2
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
                        "crate_name": _extract_crate_name_from_exec(tokens),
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


def format_transcript(
    records: list[dict[str, object]],
    subcommand: str = "prove",
    workspace_dir: Path | None = None,
) -> str:
    """Serialize workspace-bound, length-prefixed transcript payload for `MODE verify-transcript <subcommand>`."""
    lines = [f"MODE verify-transcript {subcommand}"]
    if workspace_dir is not None:
        lines.extend(collect_workspace_frames(workspace_dir))
    rec_lines: list[str] = []
    for r in records:
        kind_tag = int(r.get("kind_tag", 1))  # type: ignore[arg-type]
        crate_name = str(r.get("crate_name", "0"))
        exit_code = int(r["exit_code"])  # type: ignore[arg-type]
        absent = int(bool(r["cache_absent_before"]))
        target = str(r.get("cache_target", "") or "-")
        rec_lines.append(f"TRANSCRIPT {kind_tag} {crate_name} {exit_code} {absent} {target}")
    _append_frame(lines, "TRANSCRIPT", rec_lines)
    return "\n".join(lines) + "\n"


def _collect_verdict_axiom_lines(workspace_dir: Path) -> list[str]:
    build_dir = workspace_dir / "build"
    if not build_dir.is_dir():
        return []
    found: list[str] = []
    for p in sorted(build_dir.glob("*.axioms")):
        if p.is_file() and not p.is_symlink():
            for ln in _split_wire_lines(_read_bounded_utf8(p)):
                s = ln.strip()
                if s:
                    found.append(s)
    return found


def _verify_verdict_binary_identity(workspace_dir: Path) -> str | None:
    """If both build/<bin> and build/<bin>.verdict exist, verify exact byte equality (eth-rattle cmp invariant)."""
    build_dir = workspace_dir / "build"
    if not build_dir.is_dir():
        return None
    for vp in sorted(build_dir.glob("*.verdict")):
        if not vp.is_file() or vp.is_symlink():
            continue
        bin_path = vp.with_suffix("")
        if (
            bin_path.is_file()
            and not bin_path.is_symlink()
            and hashlib.sha256(vp.read_bytes()).digest() != hashlib.sha256(bin_path.read_bytes()).digest()
        ):
            return f"{APP_NAME}: binary-to-verdict mismatch: {bin_path} != {vp}"
    return None


def _format_core_failure(proc: subprocess.CompletedProcess[str]) -> str:
    parts = [p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip()]
    if parts:
        return "\n".join(parts) + "\n"
    return f"{APP_NAME}: core planner exited {proc.returncode}\n"


def _find_linked_binary(transcript: list[dict[str, object]]) -> str | None:
    for r in reversed(transcript):
        if int(r.get("kind_tag", -1)) == STEP_KIND_TAGS["link"]:  # type: ignore[arg-type]
            argv = [str(tok) for tok in list(r.get("argv", []))]  # type: ignore[arg-type]
            for idx, tok in enumerate(argv):
                if tok == "--output" and idx + 1 < len(argv):
                    return argv[idx + 1]
    return None


def run_core_and_execute(
    core_bin: str,
    args: list[str],
    workspace_dir: Path | None = None,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    exec_fn: Callable[[list[str]], int] | None = None,
    plan_only: bool = False,
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
) -> int:
    """Fail closed on non-zero core exit, truncated stdout, empty plans, disallowed verdict axioms, or transcript drift."""
    ws = workspace_dir or Path.cwd()
    sub = args[0] if args else "check"
    wire_in = collect_workspace_wire_stdin(sub, ws)
    proc = cmd_fn([core_bin], cwd=ws, stdin_text=wire_in, capture=True)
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
        allow_unproved=(sub != "prove"),
    )
    if rc != 0 or plan_only:
        return rc
    if sub == "prove":
        mismatch = _verify_verdict_binary_identity(ws)
        if mismatch:
            sys.stderr.write(mismatch + "\n")
            return 1
        axiom_lines = _collect_verdict_axiom_lines(ws)
        ax_wire = ["MODE verdict-axioms"]
        manifest_path = ws / "Scales.toml"
        if manifest_path.exists():
            _append_frame(ax_wire, "MANIFEST", _split_wire_lines(_read_bounded_utf8(manifest_path)))
        _append_frame(ax_wire, "AXIOMS", axiom_lines)
        ax_proc = cmd_fn([core_bin], cwd=ws, stdin_text="\n".join(ax_wire) + "\n", capture=True)
        if ax_proc.returncode != 0:
            sys.stderr.write(_format_core_failure(ax_proc))
            return ax_proc.returncode
    if transcript:
        verify = cmd_fn(
            [core_bin],
            cwd=ws,
            stdin_text=format_transcript(transcript, subcommand=sub, workspace_dir=ws),
            capture=True,
        )
        if verify.returncode != 0:
            sys.stderr.write(_format_core_failure(verify))
            return verify.returncode
    if sub == "run":
        linked_bin = _find_linked_binary(transcript)
        if linked_bin:
            run_argv = [f"./{linked_bin}" if not linked_bin.startswith("./") else linked_bin]
            run_rc = exec_fn(run_argv) if exec_fn is not None else run_host_cmd(run_argv, cwd=ws).returncode
            if run_rc != 0:
                return run_rc
    return 0


def _run_strict_core(workspace_dir: Path) -> int:
    """Invoke independent proved kernel (`antt-core --kernel both`) over emitted .contracts.cache and .theorem.cache dirs."""
    antt_core = os.environ.get("ANTT_CORE_BIN", "/root/src/rattle/antt/target/release/antt-core")
    build_dir = workspace_dir / "build"
    cache_inputs: list[str] = []
    if build_dir.is_dir():
        for pat in ("*.contracts.cache", "*.theorem.cache"):
            for p in sorted(build_dir.glob(pat)):
                if p.is_dir() and not p.is_symlink():
                    cache_inputs.append(p.relative_to(workspace_dir).as_posix())
    if not cache_inputs:
        sys.stderr.write(f"{APP_NAME}: --strict-core found zero .contracts.cache/.theorem.cache dirs under build/\n")
        return 1
    cmd = [
        antt_core,
        "--kernel",
        "both",
        "--allow-native-ext",
        "char,nat,string",
        "--allow-axioms",
        "Prim.Axiom.ac,Prim.Axiom.lem",
    ]
    base_logic = os.environ.get("SCALES_CHECKED_LOGIC", "")
    if base_logic:
        cmd.extend(shlex.split(base_logic))
    cmd.extend(cache_inputs)
    chk = run_host_cmd(cmd, cwd=workspace_dir, capture=False)
    return chk.returncode


def _parse_max_mem_gb(raw: str) -> float | None:
    try:
        val = float(raw)
    except ValueError:
        return None
    if not math.isfinite(val) or val <= 0:
        return None
    return val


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
    if sub == "new":
        is_bin = False
        force = False
        positional: list[str] = []
        for tok in args[1:]:
            if tok == "--bin":
                is_bin = True
            elif tok == "--force":
                force = True
            elif tok.startswith("-"):
                sys.stderr.write(f"{APP_NAME} new: unknown option {tok!r}\n")
                return 2
            else:
                positional.append(tok)
        if len(positional) != 1:
            sys.stderr.write(f"Usage: {APP_NAME} new <crate_name> [--bin] [--force]\n")
            return 2
        scaffold_new_crate(positional[0], Path.cwd(), is_bin=is_bin, force=force)
        print(f"{APP_NAME}: created crate {positional[0]}")
        return 0
    if sub == "cache":
        if len(args) != 2 or args[1] != "gc":
            sys.stderr.write(f"Usage: {APP_NAME} cache gc\n")
            return 2
        n = cache_gc()
        print(f"{APP_NAME}: removed {n} cache entries from {get_cache_dir()}")
        return 0
    if sub in ("fetch", "vendor"):
        if len(args) < 3 or len(args) > 4:
            sys.stderr.write(f"Usage: {APP_NAME} {sub} <https_url> <sha40> [tree_hash]\n")
            return 2
        dest = Path("vendor") if sub == "vendor" else get_cache_dir() / "git"
        tree_hash = args[3] if len(args) == 4 else None
        fetch_git_rev(args[1], args[2], dest, expected_tree_hash=tree_hash)
        print(f"{APP_NAME}: fetched {args[2]} into {dest}")
        return 0

    memory_budget_gb = DEFAULT_MEMORY_BUDGET_GB
    strict_core = False
    clean_rest: list[str] = []
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--strict-core":
            strict_core = True
            i += 1
        elif tok == "--max-mem-gb":
            if i + 1 >= len(args):
                sys.stderr.write(f"{APP_NAME}: --max-mem-gb requires a positive number\n")
                return 2
            parsed = _parse_max_mem_gb(args[i + 1])
            if parsed is None:
                sys.stderr.write(f"{APP_NAME}: invalid --max-mem-gb value: {args[i + 1]!r}\n")
                return 2
            memory_budget_gb = parsed
            i += 2
        elif tok.startswith("--max-mem-gb="):
            raw = tok.split("=", 1)[1]
            parsed = _parse_max_mem_gb(raw)
            if parsed is None:
                sys.stderr.write(f"{APP_NAME}: invalid --max-mem-gb value: {raw!r}\n")
                return 2
            memory_budget_gb = parsed
            i += 1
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
