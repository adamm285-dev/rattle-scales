"""Thin host process runner for Scales (zero planning/parsing/policy; hardened TCB)."""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile
import zlib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TextIO

from runner.archive_ingest import validate_and_extract_package_zip
from runner.attest import build_workspace_attestation, build_workspace_status
from runner.env_check import format_env_check_text, run_env_check
from runner.os_layer import (
    APP_NAME,
    DEFAULT_WSL_DISTRO,
    SAFE_CRATE_RE,
    _is_symlink_or_junction,
    _safe_is_dir,
    _safe_is_file,
    cache_gc,
    detect_backend,
    ensure_cache_dir,
    fetch_git_rev,
    get_cache_dir,
    hash_tree,
    resolve_system_binary,
    scaffold_new_crate,
    walk_workspace_files,
)
from runner.policy import audit_call_site_proof_policy
from runner.revisions import (
    append_revision_to_lockfile,
    generate_governance_templates,
    verify_revisions_ledger,
)
from runner.toolchain import (
    build_hermetic_compiler_env,
    check_if_io_tests_output,
    relativize_rattle_argv,
    resolve_toolchain_layout,
)
from runner.workspace_intel import (
    _discover_workspace_crates_checked,
    _parse_scales_manifest,
    _read_bounded_text,
    audit_verdict_axioms_files,
    compute_crate_impact,
    compute_file_sha256,
    detect_narrow_integer_types,
    discover_workspace_crates,
    parse_lockfile_security,
    scan_unconfined_fns,
    search_lemmas,
    verify_locked_workspace,
    verify_lockfile_toolchain,
    verify_lockfile_unconfined,
    verify_security_gates,
    verify_verdict_binary_identity,
    verify_workspace_source_security,
)

DEFAULT_MEMORY_BUDGET_GB = 48.0
MAX_WIRE_FILE_BYTES = 2 * 1024 * 1024
SAFE_CACHE_RE = re.compile(r"^build/[A-Za-z0-9_./-]+\.cache$")
FORBIDDEN_EXEC_FLAGS = frozenset({"--axiom", "--axioms"})
FORBIDDEN_PROVED_FLAGS = frozenset({"--unproved", "--stage1", "--fuel", "--trust-cache"})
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
        if not allow_unproved and (
            tok in FORBIDDEN_PROVED_FLAGS or any(tok.startswith(f + "=") for f in FORBIDDEN_PROVED_FLAGS)
        ):
            return f"disallowed {tok!r} flag in proved execution mode"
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
        image = os.environ.get("SCALES_DOCKER_IMAGE", "rattle-scales:latest").strip() or "rattle-scales:latest"
        return ["docker", "run", "--rm", "-i", "-v", f"{mount_dir}:/work", "-w", "/work", image] + cmd
    return cmd


def run_host_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    use_wsl: bool | None = None,
    stdin_text: str | None = None,
    capture: bool = False,
    hermetic_env: bool = False,
) -> subprocess.CompletedProcess[str]:
    full_cmd = build_backend_cmd(cmd, cwd=cwd, use_wsl=use_wsl)
    if full_cmd:
        exe = full_cmd[0]
        is_bare = bool(exe) and "/" not in exe and "\\" not in exe and not Path(exe).is_absolute()
        if exe in ("wsl", "docker") or (os.name == "nt" and is_bare):
            full_cmd = [resolve_system_binary(exe)] + full_cmd[1:]
    effective_backend = "wsl" if use_wsl is True else ("native" if use_wsl is False else detect_backend())
    run_env = build_hermetic_compiler_env() if (hermetic_env and effective_backend == "native") else None
    try:
        return subprocess.run(
            full_cmd, cwd=cwd, input=stdin_text, capture_output=capture, text=True, env=run_env, check=False
        )
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(full_cmd, 127, stdout="", stderr=str(exc))


def _sanitize_crate_name(stem: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"c_{cleaned}" if cleaned else "c_single"
    if not SAFE_CRATE_RE.match(cleaned):
        cleaned = "c_single"
    return cleaned


def prepare_single_file_scratch(rt_file: Path, cache_dir: Path | None = None) -> Path:
    """Create a temporary LF-clean scratch workspace under SCALES_CACHE_DIR for `scales run/prove <file.rt|file.rs>`."""
    crate_name = _sanitize_crate_name(rt_file.stem)
    base = ensure_cache_dir(cache_dir) / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f"single_{crate_name}_", dir=base))
    (scratch / "src").mkdir(parents=True, exist_ok=True)
    src_text = _read_bounded_utf8(rt_file)
    entry_name = "main.rs" if rt_file.suffix == ".rs" else "main.rt"
    (scratch / "src" / entry_name).write_text(src_text, encoding="utf-8", newline="\n")
    (scratch / "Scales.toml").write_text(
        f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nkind = "bin"\n'
        f'root = "src/{entry_name}"\ntarget = "x86_64-linux"\n',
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
        if p.suffix.lower() in (".antt", ".rt", ".rs") and not any(ch.isspace() for ch in rel):
            _append_frame(out, "SPEC", _split_wire_lines(_read_bounded_utf8(p)), meta=rel)
    return out


def collect_workspace_wire_stdin(subcommand: str, workspace_dir: Path) -> str:
    """Serialize MODE + length-prefixed workspace frames for scales_cli stdin."""
    lines = [f"MODE {subcommand}"] + collect_workspace_frames(workspace_dir)
    return "\n".join(lines) + "\n"


def _resolve_live_rattle_argv(
    tokens: list[str],
    workspace_dir: Path | None = None,
    stage1: bool = False,
    unproved_safe: bool = False,
) -> list[str]:
    """Resolve `rattle` executable path and optional -O3/--whole-program, --stage1, or --unproved-safe (--fuel 0)."""
    if not tokens or tokens[0] != "rattle":
        return tokens
    step = tokens[1] if len(tokens) >= 2 else ""
    proved_steps = {"contracts", "theorem", "typing", "verdict"}
    use_stage1 = stage1 or os.environ.get("SCALES_STAGE1", "").strip() == "1"
    if use_stage1 and step in proved_steps:
        raise ValueError(f"{APP_NAME}: --stage1 bootstrap compiler is forbidden for proved step {step!r}")
    if unproved_safe and step in proved_steps:
        raise ValueError(f"{APP_NAME}: --unproved-safe is only for unproved builds, not proved step {step!r}")
    layout = resolve_toolchain_layout()
    if use_stage1:
        rattle_bin = layout.stage1_bin
    else:
        rattle_bin = layout.rattle_bin
    resolved = [rattle_bin] + tokens[1:]
    if unproved_safe and step in ("build", "object") and "--fuel" not in resolved:
        resolved = resolved[:2] + ["--fuel", "0"] + resolved[2:]
    if workspace_dir is not None and (workspace_dir / "Scales.toml").is_file():
        try:
            manifest = _parse_scales_manifest(workspace_dir / "Scales.toml")
        except (OSError, ValueError):
            manifest = {}
        o3 = bool(manifest.get("o3", False))
        whole_prog = bool(manifest.get("whole_program", False))
        opt_flags: list[str] = []
        if (o3 or whole_prog) and step in ("build", "verdict"):
            if "-O3" not in resolved:
                opt_flags.append("-O3")
            if whole_prog and "--whole-program" not in resolved:
                opt_flags.append("--whole-program")
        elif o3 and step == "object" and "--baseline" not in resolved:
            if "-O3" not in resolved:
                opt_flags.append("-O3")
        if opt_flags and len(resolved) >= 2:
            resolved = resolved[:2] + opt_flags + resolved[2:]
    # If a standard library/logic args file is explicitly configured for zero-Bazel runs, splice its flags
    logic_args_env = os.environ.get("SCALES_RATTLE_EXTRA_ARGS", "").strip()
    if logic_args_env:
        extra = shlex.split(logic_args_env)
        if len(resolved) >= 2:
            resolved = resolved[:2] + extra + resolved[2:]
    return relativize_rattle_argv(resolved, workspace_dir)


def _extract_output_artifacts(tokens: list[str]) -> set[str]:
    outs: set[str] = set()
    for idx, tok in enumerate(tokens):
        if tok in ("--output", "--codegen-output", "--export-output") and idx + 1 < len(tokens):
            outs.add(tokens[idx + 1])
        elif tok.startswith(("--output=", "--codegen-output=", "--export-output=")):
            outs.add(tok.split("=", 1)[1])
    return outs


def execute_plan_parallel(
    plan_lines: Iterable[str],
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
    jobs: int = 2,
    exec_fn: Callable[[list[str]], int] | None = None,
    transcript_out: list[dict[str, object]] | None = None,
    out_stream: TextIO | None = None,
    cwd: Path | None = None,
    require_ok_sentinel: bool = False,
    require_nonempty_exec: bool = False,
    allow_unproved: bool = True,
    stage1: bool = False,
    unproved_safe: bool = False,
) -> int:
    """RAM-capped parallel DAG executor: runs independent crate steps concurrently while honoring memory_budget_gb and artifact deps."""
    out = out_stream or sys.stdout
    if not math.isfinite(memory_budget_gb) or memory_budget_gb <= 0:
        print(f"{APP_NAME}: invalid memory budget: {memory_budget_gb}", file=out)
        return 2
    max_workers = max(1, int(jobs))
    ws = cwd or Path.cwd()
    purge_runner = exec_fn or (lambda cmd: run_host_cmd(cmd, cwd=ws).returncode)

    # First pass: validate syntax, collect prints, and group PURGE_CACHE + EXEC units deterministically
    units: list[dict[str, object]] = []
    pending_purges: list[str] = []
    prints: list[str] = []
    saw_ok = False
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
            pending_purges.append(target)
        elif line.startswith("EXEC "):
            cmd_str = line[len("EXEC ") :].strip()
            try:
                tokens = shlex.split(cmd_str)
            except ValueError as exc:
                print(f"{APP_NAME}: malformed EXEC command ({exc}): {cmd_str}", file=out)
                return 2
            err = _validate_exec_tokens(tokens, allow_unproved=allow_unproved)
            if err:
                print(f"{APP_NAME}: rejected EXEC command ({err})", file=out)
                return 2
            try:
                resolved_argv = _resolve_live_rattle_argv(
                    tokens, workspace_dir=ws, stage1=stage1, unproved_safe=unproved_safe
                )
            except ValueError as exc:
                print(f"{APP_NAME}: rejected EXEC command ({exc})", file=out)
                return 2
            effective_tokens = ["rattle", *resolved_argv[1:]]
            post_err = _validate_exec_tokens(effective_tokens, allow_unproved=allow_unproved)
            if post_err:
                print(f"{APP_NAME}: rejected resolved EXEC command ({post_err})", file=out)
                return 2
            needed = step_memory_gb(effective_tokens)
            if needed > memory_budget_gb:
                print(f"{APP_NAME}: step exceeds memory budget ({needed:.1f}GB > {memory_budget_gb:.1f}GB)", file=out)
                return 2
            units.append(
                {
                    "idx": len(units),
                    "purges": pending_purges,
                    "effective_tokens": effective_tokens,
                    "resolved_argv": resolved_argv,
                    "crate_name": _extract_crate_name_from_exec(effective_tokens),
                    "kind_tag": _infer_exec_kind_tag(effective_tokens),
                    "needed_gb": needed,
                    "outputs": _extract_output_artifacts(effective_tokens),
                }
            )
            pending_purges = []
        elif line.startswith("PRINT "):
            prints.append(line[len("PRINT ") :])
        elif line.startswith("ERR "):
            print(f"{APP_NAME} error: {line[len('ERR ') :]}", file=out)
            return 1
        else:
            print(f"{APP_NAME}: unknown core directive: {line}", file=out)
            return 2

    if require_ok_sentinel and not saw_ok:
        print(f"{APP_NAME}: truncated core output (missing OK sentinel)", file=out)
        return 2
    if require_nonempty_exec and not units:
        print(f"{APP_NAME}: core planner emitted zero EXEC steps", file=out)
        return 2

    trailing_purges = list(pending_purges)
    pending_purges = []

    # Build step DAG: serialize same crate, honor workspace crate dep closure, artifact producers -> consumers, barrier on link/verdict
    has_root_manifest = ws.is_dir() and (ws / "Scales.toml").is_file()
    if ws.is_dir():
        discovered_crates, disc_errors = _discover_workspace_crates_checked(ws)
    else:
        discovered_crates, disc_errors = {}, []
    crate_dep_closure: dict[str, set[str]] = {}
    for cname in discovered_crates:
        seen_d: set[str] = set()
        stack = [str(d) for d in list(discovered_crates[cname].get("deps", []))]  # type: ignore[arg-type]
        while stack:
            cur = stack.pop()
            if cur in seen_d:
                continue
            seen_d.add(cur)
            if cur in discovered_crates:
                stack.extend(str(d) for d in list(discovered_crates[cur].get("deps", [])))  # type: ignore[arg-type]
        crate_dep_closure[cname] = seen_d

    deps: list[set[int]] = [set() for _ in units]
    for i, u in enumerate(units):
        toks: list[str] = list(u["effective_tokens"])  # type: ignore[arg-type]
        tok_set = set(toks)
        u_crate = str(u["crate_name"])
        u_dep_crates = crate_dep_closure.get(u_crate, set())
        is_barrier = u["kind_tag"] in (STEP_KIND_TAGS["link"], STEP_KIND_TAGS["verdict"])
        # Fail closed: if workspace has a manifest with discovery errors or an unrecognized crate, serialize conservatively
        force_serial = has_root_manifest and (bool(disc_errors) or (u_crate not in discovered_crates))
        for j in range(i):
            prev = units[j]
            prev_crate = str(prev["crate_name"])
            if force_serial or is_barrier or prev_crate == u_crate or prev_crate in u_dep_crates:
                deps[i].add(j)
                continue
            prev_outs: set[str] = prev["outputs"]  # type: ignore[assignment]
            if prev_outs and any(o in tok_set or any(t.endswith("=" + o) for t in toks) for o in prev_outs):
                deps[i].add(j)

    completed: set[int] = set()
    scheduled: set[int] = set()
    unit_records: dict[int, list[dict[str, object]]] = {}
    in_flight_gb = 0.0
    first_error: int | None = None

    def _run_unit(u: dict[str, object]) -> tuple[int, int, list[dict[str, object]], str | None]:
        recs: list[dict[str, object]] = []
        purges: list[str] = list(u["purges"])  # type: ignore[arg-type]
        cache_absent = False
        for target in purges:
            if not safe_purge_cache(target, purge_runner):
                return int(u["idx"]), 2, recs, f"{APP_NAME}: rejected symlink or failed to purge cache {target}"  # type: ignore[arg-type]
            recs.append(_make_purge_record(target))
            cache_absent = True
        eff_toks: list[str] = list(u["effective_tokens"])  # type: ignore[arg-type]
        res_argv: list[str] = list(u["resolved_argv"])  # type: ignore[arg-type]
        rc = (
            exec_fn(eff_toks)
            if exec_fn is not None
            else run_host_cmd(res_argv, cwd=ws, hermetic_env=True).returncode
        )
        rec: dict[str, object] = {
            "kind_tag": u["kind_tag"],
            "crate_name": u["crate_name"],
            "argv": eff_toks,
            "exit_code": rc,
            "cache_absent_before": cache_absent,
            "cache_target": "",
        }
        if rc == 0:
            io_status = check_if_io_tests_output(eff_toks, ws)
            if io_status is not None:
                rec["io_tests_status"] = io_status
        recs.append(rec)
        return int(u["idx"]), rc, recs, None  # type: ignore[arg-type]

    futures: dict[concurrent.futures.Future[tuple[int, int, list[dict[str, object]], str | None]], dict[str, object]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        while len(completed) < len(units):
            if first_error is not None and not futures:
                break
            if first_error is None:
                for u in units:
                    uid = int(u["idx"])  # type: ignore[arg-type]
                    if uid in scheduled or not deps[uid].issubset(completed):
                        continue
                    needed = float(u["needed_gb"])  # type: ignore[arg-type]
                    if len(futures) < max_workers and (in_flight_gb + needed <= memory_budget_gb + 1e-9):
                        scheduled.add(uid)
                        in_flight_gb += needed
                        futures[pool.submit(_run_unit, u)] = u
            if not futures:
                break
            done, _ = concurrent.futures.wait(futures.keys(), return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in done:
                u = futures.pop(fut)
                uid, rc, recs, err_msg = fut.result()
                in_flight_gb = max(0.0, in_flight_gb - float(u["needed_gb"]))  # type: ignore[arg-type]
                unit_records[uid] = recs
                if err_msg:
                    print(err_msg, file=out)
                if rc != 0 and first_error is None:
                    first_error = rc
                completed.add(uid)

    if transcript_out is not None:
        for uid in sorted(unit_records):
            transcript_out.extend(unit_records[uid])
    if first_error is not None:
        _cleanup_stale_outputs(units, ws)
        return first_error
    for target in trailing_purges:
        if not safe_purge_cache(target, purge_runner):
            print(f"{APP_NAME}: rejected symlink or failed to purge cache {target}", file=out)
            return 2
        if transcript_out is not None:
            transcript_out.append(_make_purge_record(target))
    for msg in prints:
        print(msg, file=out)
    return 0


def _cleanup_stale_outputs(units: list[dict[str, object]], ws: Path) -> None:
    """Remove stale link/verdict output binaries inside the workspace on build failure."""
    ws_resolved = ws.resolve()
    for u in units:
        if u.get("kind_tag") not in (STEP_KIND_TAGS["link"], STEP_KIND_TAGS["verdict"]):
            continue
        outs: set[str] = set(u.get("outputs") or set())  # type: ignore[arg-type]
        for rel in outs:
            if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                continue
            cand = ws / rel
            if cand.is_symlink() or not cand.is_file():
                continue
            try:
                cand.resolve().relative_to(ws_resolved)
            except ValueError:
                continue
            cand.unlink(missing_ok=True)


def _make_purge_record(target: str) -> dict[str, object]:
    """Build a canonical 6-key PURGE_CACHE transcript record consumed by format_transcript."""
    return {
        "kind_tag": 0,
        "crate_name": _extract_crate_name_from_cache(target),
        "argv": ["PURGE_CACHE", target],
        "exit_code": 0,
        "cache_absent_before": True,
        "cache_target": target,
    }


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
    stage1: bool = False,
    unproved_safe: bool = False,
    jobs: int = 1,
) -> int:
    if jobs > 1 and not plan_only:
        return execute_plan_parallel(
            plan_lines,
            memory_budget_gb=memory_budget_gb,
            jobs=jobs,
            exec_fn=exec_fn,
            transcript_out=transcript_out,
            out_stream=out_stream,
            cwd=cwd,
            require_ok_sentinel=require_ok_sentinel,
            require_nonempty_exec=require_nonempty_exec,
            allow_unproved=allow_unproved,
            stage1=stage1,
            unproved_safe=unproved_safe,
        )
    out = out_stream or sys.stdout
    if not math.isfinite(memory_budget_gb) or memory_budget_gb <= 0:
        print(f"{APP_NAME}: invalid memory budget: {memory_budget_gb}", file=out)
        return 2
    ws = cwd or Path.cwd()
    plan_list = list(plan_lines)
    purge_runner = exec_fn or (lambda cmd: run_host_cmd(cmd, cwd=ws).returncode)
    cache_absent_for_next = False
    saw_ok = False
    exec_count = 0
    for raw in plan_list:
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
            if not safe_purge_cache(target, purge_runner):
                print(f"{APP_NAME}: rejected symlink or failed to purge cache {target}", file=out)
                return 2
            if transcript_out is not None:
                transcript_out.append(_make_purge_record(target))
            cache_absent_for_next = True
        elif line.startswith("EXEC "):
            cmd_str = line[len("EXEC ") :].strip()
            exec_count += 1
            if plan_only:
                try:
                    preview_toks = shlex.split(cmd_str)
                    if preview_toks and preview_toks[0] == "rattle":
                        resolved_preview = _resolve_live_rattle_argv(
                            preview_toks,
                            workspace_dir=ws,
                            stage1=stage1,
                            unproved_safe=unproved_safe,
                        )
                        print(" ".join(["rattle"] + resolved_preview[1:]), file=out)
                    else:
                        print(cmd_str, file=out)
                except ValueError:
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
            try:
                resolved_argv = _resolve_live_rattle_argv(
                    tokens,
                    workspace_dir=ws,
                    stage1=stage1,
                    unproved_safe=unproved_safe,
                )
            except ValueError as exc:
                print(f"{APP_NAME}: rejected EXEC command ({exc})", file=out)
                return 2
            effective_tokens = ["rattle", *resolved_argv[1:]]
            post_err = _validate_exec_tokens(effective_tokens, allow_unproved=allow_unproved)
            if post_err:
                print(f"{APP_NAME}: rejected resolved EXEC command ({post_err})", file=out)
                return 2
            needed = step_memory_gb(effective_tokens)
            if needed > memory_budget_gb:
                print(
                    f"{APP_NAME}: step exceeds memory budget ({needed:.1f}GB > {memory_budget_gb:.1f}GB)",
                    file=out,
                )
                return 2
            rc = (
                exec_fn(effective_tokens)
                if exec_fn is not None
                else run_host_cmd(resolved_argv, cwd=ws, hermetic_env=True).returncode
            )
            if transcript_out is not None:
                rec: dict[str, object] = {
                    "kind_tag": _infer_exec_kind_tag(effective_tokens),
                    "crate_name": _extract_crate_name_from_exec(effective_tokens),
                    "argv": effective_tokens,
                    "exit_code": rc,
                    "cache_absent_before": cache_absent_for_next,
                    "cache_target": "",
                }
                if rc == 0:
                    io_status = check_if_io_tests_output(effective_tokens, ws)
                    if io_status is not None:
                        rec["io_tests_status"] = io_status
                transcript_out.append(rec)
            cache_absent_for_next = False
            if rc != 0:
                planned_units: list[dict[str, object]] = []
                for pl in plan_list:
                    s = pl.strip()
                    if s.startswith("EXEC "):
                        try:
                            ptoks = shlex.split(s[len("EXEC ") :].strip())
                        except ValueError:
                            continue
                        planned_units.append(
                            {
                                "kind_tag": _infer_exec_kind_tag(ptoks),
                                "outputs": _extract_output_artifacts(ptoks),
                            }
                        )
                _cleanup_stale_outputs(planned_units, ws)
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


def _resolve_live_toolchain_sha256(
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    cwd: Path | None = None,
    stage1: bool = False,
) -> str | None:
    use_stage1 = stage1 or os.environ.get("SCALES_STAGE1", "").strip() == "1"
    layout = resolve_toolchain_layout()
    rattle_bin = layout.stage1_bin if use_stage1 else layout.rattle_bin
    if detect_backend() == "native":
        local_p = Path(rattle_bin)
        if _is_symlink_or_junction(local_p):
            return None
        if _safe_is_file(local_p):
            try:
                return compute_file_sha256(local_p)
            except OSError:
                return None
    proc = cmd_fn(["sha256sum", rattle_bin], cwd=cwd, capture=True)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip().split()[0].lower()
    return None


_REMOTE_HASH_TREE_PY = (
    "import hashlib, os, sys\n"
    "from pathlib import Path\n"
    "r = Path(sys.argv[1])\n"
    "if not r.is_dir() or r.is_symlink():\n"
    "    sys.exit(2)\n"
    "es = []\n"
    "rs = str(r)\n"
    "for dp, dns, fns in os.walk(rs, topdown=True, followlinks=False):\n"
    "    b = Path(dp)\n"
    "    kd = []\n"
    "    for d in sorted(dns):\n"
    "        if d == '.git':\n"
    "            continue\n"
    "        cd = b / d\n"
    "        if cd.is_symlink():\n"
    "            es.append((cd.relative_to(r).as_posix(), cd))\n"
    "            continue\n"
    "        kd.append(d)\n"
    "    dns[:] = kd\n"
    "    for fn in sorted(fns):\n"
    "        p = b / fn\n"
    "        if p.is_symlink() or p.is_file():\n"
    "            es.append((p.relative_to(r).as_posix(), p))\n"
    "es.sort(key=lambda x: x[0])\n"
    "h = hashlib.sha256()\n"
    "for rel, p in es:\n"
    "    rb = rel.encode('utf-8')\n"
    "    if p.is_symlink():\n"
    "        lt = os.readlink(p).encode('utf-8')\n"
    "        h.update(f'L:{len(rb)}:'.encode() + rb + f':{len(lt)}:'.encode() + lt + b'\\n')\n"
    "        continue\n"
    "    sz = p.stat().st_size\n"
    "    h.update(f'F:{len(rb)}:'.encode() + rb + f':{sz}:'.encode())\n"
    "    with p.open('rb') as fh:\n"
    "        while chunk := fh.read(65536):\n"
    "            h.update(chunk)\n"
    "    h.update(b'\\n')\n"
    "print(h.hexdigest())\n"
)


def _resolve_live_logic_sha256(
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    cwd: Path | None = None,
) -> str | None:
    layout = resolve_toolchain_layout()
    logic_path = layout.checked_logic or ""
    if not logic_path:
        return None
    if detect_backend() == "native":
        lp = Path(logic_path)
        if _is_symlink_or_junction(lp):
            return None
        try:
            if _safe_is_file(lp):
                return compute_file_sha256(lp)
            if _safe_is_dir(lp):
                return hash_tree(lp)
        except OSError:
            return None
    proc = cmd_fn(["sha256sum", logic_path], cwd=cwd, capture=True)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip().split()[0].lower()
    # Directory checked_logic inside WSL2/Docker: use exact length-framed hash_tree algorithm for cross-backend parity
    dir_proc = cmd_fn(["python3", "-P", "-c", _REMOTE_HASH_TREE_PY, logic_path], cwd=cwd, capture=True)
    if dir_proc.returncode == 0 and dir_proc.stdout.strip():
        return dir_proc.stdout.strip().split()[0].lower()
    return None


def _resolve_live_antt_core_sha256(
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    cwd: Path | None = None,
) -> str | None:
    layout = resolve_toolchain_layout()
    antt_bin = layout.antt_core_bin
    if detect_backend() == "native":
        local_p = Path(antt_bin)
        if _is_symlink_or_junction(local_p):
            return None
        if _safe_is_file(local_p):
            try:
                return compute_file_sha256(local_p)
            except OSError:
                return None
    proc = cmd_fn(["sha256sum", antt_bin], cwd=cwd, capture=True)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip().split()[0].lower()
    return None


def _resolve_live_toolchain_pins(
    ws: Path,
    *,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    rattle_sha256: str | None = None,
    stage1: bool = False,
    lock_meta: dict[str, object] | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Resolve live (rattle, checked_logic, antt_core) SHA-256 hashes only for pins declared in Scales.lock."""
    meta = lock_meta
    if meta is None:
        lock_path = ws / "Scales.lock"
        meta = parse_lockfile_security(lock_path) if (lock_path.is_file() and not _is_symlink_or_junction(lock_path)) else {}
    live_rattle = rattle_sha256
    if live_rattle is None and meta.get("rattle_toolchain_sha256") is not None:
        live_rattle = _resolve_live_toolchain_sha256(cmd_fn=cmd_fn, cwd=ws, stage1=stage1)
    live_logic = (
        _resolve_live_logic_sha256(cmd_fn=cmd_fn, cwd=ws) if meta.get("checked_logic_sha256") is not None else None
    )
    live_antt = (
        _resolve_live_antt_core_sha256(cmd_fn=cmd_fn, cwd=ws) if meta.get("antt_core_sha256") is not None else None
    )
    return live_rattle, live_logic, live_antt


def _validate_safe_output_path(out_path: Path, *, workspace_root: Path | None = None) -> str | None:
    """Reject symlink/junction leaf OR ancestor directories (and workspace escape when workspace_root is given)."""
    abs_target = out_path if out_path.is_absolute() else (Path.cwd() / out_path)
    check_nodes = [abs_target] + list(abs_target.parents)
    for node in check_nodes:
        if node.parent == node:
            break
        if _is_symlink_or_junction(node):
            return f"{APP_NAME}: refusing symlink or junction output path component: {node}"
    if workspace_root is not None:
        if _is_symlink_or_junction(workspace_root):
            return f"{APP_NAME}: refusing symlink or junction workspace root: {workspace_root}"
        try:
            abs_target.parent.resolve().relative_to(workspace_root.resolve())
        except ValueError:
            return f"{APP_NAME}: output path escapes workspace boundary: {out_path}"
    return None


def _preflight_lockfile_guards(
    ws: Path,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    rattle_sha256: str | None = None,
    stage1: bool = False,
) -> list[str]:
    """Enforce source security (#[path], include!, invisible/bidi Unicode, Origin isolation), [policy], revisions ledger, and Scales.lock pins."""
    errors: list[str] = list(verify_workspace_source_security(ws))
    for perr in audit_call_site_proof_policy(ws):
        if perr not in errors:
            errors.append(perr)
    lock_path = ws / "Scales.lock"
    if not lock_path.exists() and not lock_path.is_symlink():
        return errors
    for rerr in verify_revisions_ledger(lock_path, workspace_dir=ws):
        if rerr not in errors:
            errors.append(rerr)
    meta = parse_lockfile_security(lock_path)
    lock_errors: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
    if lock_errors:
        errors.extend(lock_errors)
        return errors
    if (
        meta["rattle_toolchain_sha256"] is not None
        or meta["checked_logic_sha256"] is not None
        or meta.get("antt_core_sha256") is not None
    ):
        live_sha, live_logic, live_antt = _resolve_live_toolchain_pins(
            ws, cmd_fn=cmd_fn, rattle_sha256=rattle_sha256, stage1=stage1, lock_meta=meta
        )
        errors.extend(
            verify_lockfile_toolchain(
                ws,
                actual_rattle_sha256=live_sha,
                actual_logic_sha256=live_logic,
                actual_antt_core_sha256=live_antt,
                lock_meta=meta,
            )
        )
    for err in verify_lockfile_unconfined(ws, lock_meta=meta):
        if err not in errors:
            errors.append(err)
    return errors


def run_core_and_execute(
    core_bin: str,
    args: list[str],
    workspace_dir: Path | None = None,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] = run_host_cmd,
    exec_fn: Callable[[list[str]], int] | None = None,
    plan_only: bool = False,
    memory_budget_gb: float = DEFAULT_MEMORY_BUDGET_GB,
    stage1: bool = False,
    unproved_safe: bool = False,
    rattle_sha256: str | None = None,
    locked: bool = False,
    frozen: bool = False,
    jobs: int = 1,
) -> int:
    """Fail closed on lockfile drift, --locked/--frozen violations, non-zero core exit, truncated stdout, empty plans, disallowed axioms, or transcript drift."""
    ws = workspace_dir or Path.cwd()
    sub = args[0] if args else "check"
    effective_locked = locked or frozen
    effective_stage1 = stage1 or os.environ.get("SCALES_STAGE1", "").strip() == "1"
    if effective_stage1 and sub == "prove":
        sys.stderr.write(f"{APP_NAME}: --stage1 is forbidden for `scales prove` (unproved builds only)\n")
        return 2
    if unproved_safe and sub == "prove":
        sys.stderr.write(f"{APP_NAME}: --unproved-safe is only for unproved builds, not `scales prove`\n")
        return 2
    if effective_locked:
        locked_errs = verify_locked_workspace(ws)
        if locked_errs:
            for msg in locked_errs:
                sys.stderr.write(msg + "\n")
            return 1
    if sub in ("build", "run") and not plan_only and not unproved_safe:
        narrow_types = detect_narrow_integer_types(ws)
        if narrow_types:
            sys.stderr.write(
                f"[WARN] {APP_NAME}: unproved `{sub}` detected narrow integers ({', '.join(narrow_types)}); "
                "upstream unproved specialization can drop narrow-width masking unless `--unproved-safe` (--fuel 0) or `scales prove` is used.\n"
            )
    if sub in ("check", "build", "prove", "plan", "run"):
        guard_errors = _preflight_lockfile_guards(
            ws,
            cmd_fn=cmd_fn,
            rattle_sha256=rattle_sha256,
            stage1=effective_stage1,
        )
        if guard_errors:
            for msg in guard_errors:
                sys.stderr.write(msg + "\n")
            return 1
    try:
        wire_in = collect_workspace_wire_stdin(sub, ws)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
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
        stage1=effective_stage1,
        unproved_safe=unproved_safe,
        jobs=jobs,
    )
    if rc != 0 or plan_only:
        return rc
    if sub == "prove":
        mismatch = verify_verdict_binary_identity(ws)
        if mismatch:
            sys.stderr.write(mismatch + "\n")
            return 1
        ax_audit_errs = audit_verdict_axioms_files(ws)
        if ax_audit_errs:
            for msg in ax_audit_errs:
                sys.stderr.write(msg + "\n")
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
    """Invoke independent proved kernel (`antt-core --kernel both`) over emitted .contracts/.theorem/.typing.cache dirs."""
    lock_path = workspace_dir / "Scales.lock"
    if lock_path.is_file() and not _is_symlink_or_junction(lock_path):
        meta = parse_lockfile_security(lock_path)
        if meta.get("antt_core_sha256") is not None:
            live_r, live_l, live_a = _resolve_live_toolchain_pins(workspace_dir, lock_meta=meta)
            pin_errs = verify_lockfile_toolchain(
                workspace_dir,
                actual_rattle_sha256=live_r,
                actual_logic_sha256=live_l,
                actual_antt_core_sha256=live_a,
                lock_meta=meta,
            )
            if pin_errs:
                for e in pin_errs:
                    sys.stderr.write(e + "\n")
                return 1
    layout = resolve_toolchain_layout()
    antt_core = layout.antt_core_bin
    build_dir = workspace_dir / "build"
    if _is_symlink_or_junction(build_dir):
        sys.stderr.write(f"{APP_NAME}: --strict-core refusing symlink or junction build directory: {build_dir}\n")
        return 2
    cache_inputs: list[str] = []
    if build_dir.is_dir():
        for pat in ("*.contracts.cache", "*.theorem.cache", "*.typing.cache"):
            for p in sorted(build_dir.glob(pat)):
                if p.is_dir() and not _is_symlink_or_junction(p):
                    cache_inputs.append(p.relative_to(workspace_dir).as_posix())
    if not cache_inputs:
        sys.stderr.write(
            f"{APP_NAME}: --strict-core found zero .contracts.cache/.theorem.cache/.typing.cache dirs under build/\n"
        )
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
    base_logic = layout.checked_logic or ""
    if base_logic:
        cmd.append(base_logic)
    cmd.extend(cache_inputs)
    chk = run_host_cmd(cmd, cwd=workspace_dir, capture=False, hermetic_env=True)
    return chk.returncode


def _run_sdcs_ext_module(module_name: str, sub_args: list[str]) -> int:
    """Invoke a sibling sdcs_ext module with `-P` (safe path) so hostile workspace CWD files can never hijack imports."""
    pkg_root = str(Path(__file__).resolve().parent.parent)
    child_env = dict(os.environ)
    existing_pp = child_env.get("PYTHONPATH", "")
    parts = [p for p in existing_pp.split(os.pathsep) if p and p != pkg_root]
    child_env["PYTHONPATH"] = os.pathsep.join([pkg_root, *parts])
    return subprocess.run(
        [sys.executable, "-P", "-m", module_name] + sub_args,
        env=child_env,
        check=False,
    ).returncode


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
        print(
            f"Usage: {APP_NAME} <new|check|build|prove|run|plan|tree|lemmas|impact|diff|revise|attest|status|env-check|verify-gates|init-governance|import-zip|fetch|vendor|cache|audit> [options]"
        )
        return 0
    sub = args[0]
    if sub == "diff":
        return _run_sdcs_ext_module("sdcs_ext.contract_diff", args[1:])
    if sub == "env-check":
        as_json = False
        ws_dir = Path.cwd()
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} env-check: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            else:
                sys.stderr.write(f"{APP_NAME} env-check: unknown option {tok!r}\n")
                return 2
        rep = run_env_check(ws_dir)
        print(json.dumps(rep, indent=2) if as_json else format_env_check_text(rep))
        return 0 if rep["passed"] else 1
    if sub == "status":
        as_json = False
        strict = False
        run_core = False
        ws_dir = Path.cwd()
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--strict":
                strict = True
                idx += 1
            elif tok == "--run-kernel":
                run_core = True
                idx += 1
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} status: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            else:
                sys.stderr.write(f"{APP_NAME} status: unknown option {tok!r}\n")
                return 2
        live_rattle_st, live_logic_st, live_antt_st = _resolve_live_toolchain_pins(ws_dir)
        st = build_workspace_status(
            ws_dir,
            run_antt_core=run_core,
            cmd_fn=(lambda cmd, cwd=None, capture=True: run_host_cmd(cmd, cwd=cwd, capture=capture, hermetic_env=True))
            if run_core
            else None,
            actual_rattle_sha256=live_rattle_st,
            actual_logic_sha256=live_logic_st,
            actual_antt_core_sha256=live_antt_st,
        )
        if as_json:
            print(json.dumps(st, indent=2))
        else:
            print(f"[{APP_NAME} status] verdict={st['verdict']}")
            for r in list(st.get("verdict_reasons", [])):  # type: ignore[arg-type]
                print(f"  - {r}")
        if strict or run_core:
            return 0 if st["verdict"] in ("VERIFIED", "CONDITIONAL") else 1
        return 1 if st["verdict"] == "FAILED" else 0
    if sub == "attest":
        as_json = False
        run_core = False
        strict = False
        ws_dir = Path.cwd()
        out_path: Path | None = None
        antt_report_file: Path | None = None
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--run-kernel":
                run_core = True
                idx += 1
            elif tok == "--strict":
                strict = True
                idx += 1
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} attest: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            elif tok == "--output":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} attest: --output requires a file path\n")
                    return 2
                out_path = Path(args[idx + 1])
                idx += 2
            elif tok == "--antt-report":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} attest: --antt-report requires a JSON file path\n")
                    return 2
                antt_report_file = Path(args[idx + 1])
                idx += 2
            else:
                sys.stderr.write(f"{APP_NAME} attest: unknown option {tok!r}\n")
                return 2
        rep_json = None
        if antt_report_file is not None:
            if _is_symlink_or_junction(antt_report_file) or not antt_report_file.is_file():
                sys.stderr.write(f"{APP_NAME} attest: invalid --antt-report file: {antt_report_file}\n")
                return 2
            try:
                rep_json = _read_bounded_text(antt_report_file)
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"{APP_NAME} attest: cannot read --antt-report: {exc}\n")
                return 2
        if out_path is not None:
            out_err = _validate_safe_output_path(out_path)
            if out_err:
                sys.stderr.write(out_err + "\n")
                return 2
        live_rattle_att, live_logic_att, live_antt_att = _resolve_live_toolchain_pins(ws_dir)
        att = build_workspace_attestation(
            ws_dir,
            run_antt_core=run_core,
            cmd_fn=(lambda cmd, cwd=None, capture=True: run_host_cmd(cmd, cwd=cwd, capture=capture, hermetic_env=True)),
            antt_report_json=rep_json,
            actual_rattle_sha256=live_rattle_att,
            actual_logic_sha256=live_logic_att,
            actual_antt_core_sha256=live_antt_att,
        )
        if out_path is not None:
            out_err_post = _validate_safe_output_path(out_path)
            if out_err_post:
                sys.stderr.write(out_err_post + "\n")
                return 2
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(att, indent=2) + "\n", encoding="utf-8", newline="\n")
        if as_json:
            print(json.dumps(att, indent=2))
        else:
            print(f"[{APP_NAME} attest] verdict={att['verdict']} schema={att['schema']}")
            for r in list(att.get("verdict_reasons", [])):  # type: ignore[arg-type]
                print(f"  - {r}")
        if strict or run_core:
            return 0 if att["verdict"] in ("VERIFIED", "CONDITIONAL") else 1
        return 1 if att["verdict"] == "FAILED" else 0
    if sub == "revise":
        crate_name = ""
        reason = ""
        ws_dir = Path.cwd()
        receipt_p: Path | None = None
        as_json = False
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--crate":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} revise: --crate requires a crate name\n")
                    return 2
                crate_name = args[idx + 1]
                idx += 2
            elif tok == "--reason":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} revise: --reason requires text\n")
                    return 2
                reason = args[idx + 1]
                idx += 2
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} revise: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            elif tok == "--audit-receipt":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} revise: --audit-receipt requires a file path\n")
                    return 2
                receipt_p = Path(args[idx + 1])
                idx += 2
            elif tok == "--json":
                as_json = True
                idx += 1
            else:
                sys.stderr.write(f"{APP_NAME} revise: unknown option {tok!r}\n")
                return 2
        if not crate_name or not reason:
            sys.stderr.write(
                f"Usage: {APP_NAME} revise --crate <name> --reason <text> [--workspace <dir>] [--audit-receipt <file>] [--json]\n"
            )
            return 2
        discovered = discover_workspace_crates(ws_dir)
        if crate_name not in discovered:
            available = ", ".join(sorted(discovered)) or "none"
            sys.stderr.write(
                f"{APP_NAME} revise: crate {crate_name!r} not found in workspace {ws_dir} (found: {available})\n"
            )
            return 2
        cdir = discovered[crate_name]["dir"]
        try:
            entry = append_revision_to_lockfile(
                ws_dir / "Scales.lock",
                crate_name,
                cdir,  # type: ignore[arg-type]
                reason,
                audit_receipt_path=receipt_p,
            )
        except ValueError as exc:
            sys.stderr.write(str(exc) + "\n")
            return 1
        if as_json:
            print(json.dumps(entry, indent=2))
        else:
            print(
                f"{APP_NAME}: recorded revision seq={entry['seq']} for {crate_name} "
                f"(new_contract_hash={str(entry['new_contract_hash'])[:16]}...)"
            )
        return 0
    if sub == "init-governance":
        owner = "@security-reviewers"
        ws_dir = Path.cwd()
        write_files = False
        force_write = False
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--owner" and idx + 1 < len(args):
                owner = args[idx + 1]
                idx += 2
            elif tok == "--workspace" and idx + 1 < len(args):
                ws_dir = Path(args[idx + 1])
                idx += 2
            elif tok == "--write":
                write_files = True
                idx += 1
            elif tok == "--force":
                force_write = True
                idx += 1
            else:
                sys.stderr.write(f"{APP_NAME} init-governance: unknown option {tok!r}\n")
                return 2
        templates = generate_governance_templates(owner_handle=owner)
        if write_files:
            for rel, content in templates.items():
                dest_p = ws_dir / rel
                path_err = _validate_safe_output_path(dest_p, workspace_root=ws_dir)
                if path_err:
                    sys.stderr.write(path_err + "\n")
                    return 2
                if dest_p.exists() and not force_write:
                    sys.stderr.write(
                        f"{APP_NAME} init-governance: refusing to overwrite existing {dest_p} (pass --force to overwrite)\n"
                    )
                    return 1
                dest_p.parent.mkdir(parents=True, exist_ok=True)
                dest_p.write_text(content, encoding="utf-8", newline="\n")
                print(f"{APP_NAME}: wrote {rel}")
        else:
            for rel, content in templates.items():
                print(f"=== {rel} ===\n{content}")
        return 0
    if sub == "import-zip":
        if len(args) != 3:
            sys.stderr.write(f"Usage: {APP_NAME} import-zip <archive.zip> <dest_dir>\n")
            return 2
        try:
            summary = validate_and_extract_package_zip(Path(args[1]), Path(args[2]))
        except (OSError, ValueError, TypeError, zipfile.BadZipFile, zlib.error) as exc:
            sys.stderr.write(str(exc) + "\n")
            return 1
        print(json.dumps(summary, indent=2))
        return 0
    if sub == "verify-gates":
        as_json = False
        for tok in args[1:]:
            if tok == "--json":
                as_json = True
            else:
                sys.stderr.write(f"{APP_NAME} verify-gates: unknown option {tok!r}\n")
                return 2
        checks = verify_security_gates()
        all_ok = all(bool(item["passed"]) for item in checks)
        if as_json:
            print(json.dumps({"passed": all_ok, "checks": checks}, indent=2))
        else:
            for item in checks:
                status = "PASS" if item["passed"] else "FAIL"
                print(f"[{status}] {item['check']}: {item['detail']}")
            passed_n = sum(1 for item in checks if item["passed"])
            print(f"{APP_NAME} verify-gates: {passed_n}/{len(checks)} security checks passed")
        return 0 if all_ok else 1
    if sub == "audit":
        return _run_sdcs_ext_module("sdcs_ext.cli", args[1:])
    if sub == "lemmas":
        query = ""
        ws_dir = Path.cwd()
        limit = 10
        as_json = False
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} lemmas: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            elif tok == "--limit":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} lemmas: --limit requires a positive integer\n")
                    return 2
                try:
                    limit = int(args[idx + 1])
                except ValueError:
                    sys.stderr.write(f"{APP_NAME} lemmas: invalid --limit {args[idx + 1]!r}\n")
                    return 2
                if limit < 1:
                    sys.stderr.write(f"{APP_NAME} lemmas: --limit must be >= 1, got {limit}\n")
                    return 2
                idx += 2
            elif tok.startswith("-"):
                sys.stderr.write(f"{APP_NAME} lemmas: unknown option {tok!r}\n")
                return 2
            else:
                query = tok
                idx += 1
        hits = search_lemmas(ws_dir, query, limit=limit)
        if as_json:
            print(json.dumps([{"name": h.name, "kind": h.kind, "file": h.file, "line": h.line, "signature": h.signature} for h in hits], indent=2))
        elif not hits:
            print(f"{APP_NAME} lemmas: no public lemmas matching {query!r} under {ws_dir}")
        else:
            for h in hits:
                print(h.format_compact())
        return 0
    if sub == "impact":
        target_crate = ""
        ws_dir = Path.cwd()
        as_json = False
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--json":
                as_json = True
                idx += 1
            elif tok == "--workspace":
                if idx + 1 >= len(args):
                    sys.stderr.write(f"{APP_NAME} impact: --workspace requires a directory path\n")
                    return 2
                ws_dir = Path(args[idx + 1])
                idx += 2
            elif tok.startswith("-"):
                sys.stderr.write(f"{APP_NAME} impact: unknown option {tok!r}\n")
                return 2
            else:
                target_crate = tok
                idx += 1
        if not target_crate:
            sys.stderr.write(f"Usage: {APP_NAME} impact <crate_name> [--workspace <dir>] [--json]\n")
            return 2
        try:
            report = compute_crate_impact(ws_dir, target_crate)
        except (KeyError, ValueError) as exc:
            sys.stderr.write(str(exc) + "\n")
            return 2
        print(json.dumps(report.to_dict(), indent=2) if as_json else report.format_text())
        return 0
    if sub == "new":
        is_bin = False
        force = False
        use_rs = False
        positional: list[str] = []
        for tok in args[1:]:
            if tok == "--bin":
                is_bin = True
            elif tok == "--rs":
                use_rs = True
            elif tok == "--force":
                force = True
            elif tok.startswith("-"):
                sys.stderr.write(f"{APP_NAME} new: unknown option {tok!r}\n")
                return 2
            else:
                positional.append(tok)
        if len(positional) != 1:
            sys.stderr.write(f"Usage: {APP_NAME} new <crate_name> [--bin] [--rs] [--force]\n")
            return 2
        scaffold_new_crate(positional[0], Path.cwd(), is_bin=is_bin, force=force, use_rs=use_rs)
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
        fetch_offline = False
        pos_args: list[str] = []
        for tok in args[1:]:
            if tok in ("--frozen", "--offline"):
                fetch_offline = True
            elif tok.startswith("-"):
                sys.stderr.write(f"{APP_NAME} {sub}: unknown option {tok!r}\n")
                return 2
            else:
                pos_args.append(tok)
        if len(pos_args) < 2 or len(pos_args) > 3:
            sys.stderr.write(f"Usage: {APP_NAME} {sub} <https_url> <sha40> [tree_hash] [--frozen]\n")
            return 2
        dest = Path("vendor") if sub == "vendor" else ensure_cache_dir() / "git"
        tree_hash = pos_args[2] if len(pos_args) == 3 else None
        prev_off = os.environ.get("SCALES_OFFLINE")
        if fetch_offline:
            os.environ["SCALES_OFFLINE"] = "1"
        try:
            fetch_git_rev(pos_args[0], pos_args[1], dest, expected_tree_hash=tree_hash)
        except (OSError, ValueError, RuntimeError) as exc:
            sys.stderr.write(str(exc) + "\n")
            return 1
        finally:
            if fetch_offline:
                if prev_off is None:
                    os.environ.pop("SCALES_OFFLINE", None)
                else:
                    os.environ["SCALES_OFFLINE"] = prev_off
        print(f"{APP_NAME}: fetched {pos_args[1]} into {dest}")
        return 0

    memory_budget_gb = DEFAULT_MEMORY_BUDGET_GB
    strict_core = False
    stage1 = False
    unproved_safe = False
    show_io = False
    locked = False
    frozen = False
    jobs = 1
    clean_rest: list[str] = []
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--strict-core":
            strict_core = True
            i += 1
        elif tok == "--stage1":
            stage1 = True
            i += 1
        elif tok == "--unproved-safe":
            unproved_safe = True
            i += 1
        elif tok == "--locked":
            locked = True
            i += 1
        elif tok == "--frozen":
            frozen = True
            locked = True
            i += 1
        elif tok in ("--jobs", "-j"):
            if i + 1 >= len(args):
                sys.stderr.write(f"{APP_NAME}: {tok} requires a positive integer\n")
                return 2
            try:
                jobs = int(args[i + 1])
            except ValueError:
                sys.stderr.write(f"{APP_NAME}: invalid {tok} value: {args[i + 1]!r}\n")
                return 2
            if jobs < 1:
                sys.stderr.write(f"{APP_NAME}: {tok} must be >= 1, got {jobs}\n")
                return 2
            i += 2
        elif tok.startswith("--jobs="):
            raw_j = tok.split("=", 1)[1]
            try:
                jobs = int(raw_j)
            except ValueError:
                sys.stderr.write(f"{APP_NAME}: invalid --jobs value: {raw_j!r}\n")
                return 2
            if jobs < 1:
                sys.stderr.write(f"{APP_NAME}: --jobs must be >= 1, got {jobs}\n")
                return 2
            i += 1
        elif tok == "--io" and sub == "tree":
            show_io = True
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

    prev_offline = os.environ.get("SCALES_OFFLINE")
    if frozen:
        os.environ["SCALES_OFFLINE"] = "1"
    try:
        core_bin = os.environ.get("SCALES_CORE_BIN", "/root/src/scales/core/build/scales_core")
        if sub in ("run", "prove") and clean_rest and clean_rest[0].endswith((".rt", ".rs")):
            scratch = prepare_single_file_scratch(Path(clean_rest[0]))
            try:
                rc = run_core_and_execute(
                    core_bin,
                    [sub] + clean_rest[1:],
                    workspace_dir=scratch,
                    memory_budget_gb=memory_budget_gb,
                    stage1=stage1,
                    unproved_safe=unproved_safe,
                    locked=locked,
                    frozen=frozen,
                    jobs=jobs,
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
            stage1=stage1,
            unproved_safe=unproved_safe,
            locked=locked,
            frozen=frozen,
            jobs=jobs,
        )
        if rc != 0:
            return rc
        if sub == "tree" and show_io:
            discovered = discover_workspace_crates(Path.cwd())
            for cname in sorted(discovered):
                croot = str(discovered[cname].get("root", "")) or None
                fns = scan_unconfined_fns(discovered[cname]["dir"], root_rel=croot)  # type: ignore[arg-type]
                tag = ", ".join(fns) if fns else "PURE (0 unconfined)"
                print(f"[IO_SURFACE] {cname}: {tag}")
        if sub == "prove" and strict_core:
            return _run_strict_core(Path.cwd())
        return 0
    finally:
        if frozen:
            if prev_offline is None:
                os.environ.pop("SCALES_OFFLINE", None)
            else:
                os.environ["SCALES_OFFLINE"] = prev_offline


if __name__ == "__main__":
    raise SystemExit(main())
