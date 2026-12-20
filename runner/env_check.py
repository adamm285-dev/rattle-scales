"""Read-only environment & WSL2 preflight (`scales env-check`): AVX2, RAM/.wslconfig, 9p, autocrlf, CRLF, reserved names, toolchain SHA."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from runner.os_layer import (
    APP_NAME,
    WINDOWS_RESERVED_DEVICE_NAMES,
    _is_symlink_or_junction,
    _safe_is_file,
    resolve_system_binary,
    walk_workspace_files,
)
from runner.toolchain import resolve_toolchain_layout
from runner.workspace_intel import (
    MAX_INTEL_FILE_BYTES,
    compute_file_sha256,
    parse_lockfile_security,
)

WSLCONFIG_MEM_RE = re.compile(r"(?im)^\s*memory\s*=\s*([0-9]+)\s*(gb|g|mb|m)\b")
MIN_RECOMMENDED_RAM_GB = 16.0


def _check_avx2(platform_name: str, cpuinfo_text: str | None = None) -> dict[str, str]:
    if cpuinfo_text is not None:
        low = cpuinfo_text.lower()
        ok = all(re.search(rf"\b{flag}\b", low) for flag in ("avx2", "bmi1", "bmi2", "fma"))
        return {
            "id": "isa_avx2",
            "status": "OK" if ok else "FAIL",
            "message": "x86-64-v3 (AVX2/BMI1/BMI2/FMA) detected" if ok else "missing x86-64-v3 CPU flags (AVX2/BMI1/BMI2/FMA)",
            "hint": "" if ok else "Rattle's default target assumes x86-64-v3 (AVX2+BMI2+FMA).",
        }
    if platform_name.startswith("linux"):
        p = Path("/proc/cpuinfo")
        if p.is_file():
            try:
                return _check_avx2(platform_name, cpuinfo_text=p.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                pass
        return {
            "id": "isa_avx2",
            "status": "WARN",
            "message": "could not inspect /proc/cpuinfo for AVX2",
            "hint": "Verify CPU supports x86-64-v3 (`grep -m1 avx2 /proc/cpuinfo`).",
        }
    if platform_name == "win32":
        try:
            import ctypes

            has_avx2 = bool(ctypes.windll.kernel32.IsProcessorFeaturePresent(40))
            return {
                "id": "isa_avx2",
                "status": "OK" if has_avx2 else "FAIL",
                "message": "Host Windows CPU reports AVX2 support" if has_avx2 else "Host Windows CPU does not report AVX2",
                "hint": "" if has_avx2 else "Rattle x86-64-v3 binaries require AVX2.",
            }
        except (AttributeError, OSError):
            return {
                "id": "isa_avx2",
                "status": "WARN",
                "message": "could not query Windows IsProcessorFeaturePresent(AVX2)",
                "hint": "Verify CPU supports x86-64-v3.",
            }
    return {
        "id": "isa_avx2",
        "status": "WARN",
        "message": f"AVX2 check not available on platform {platform_name}",
        "hint": "Use Docker or an x86-64-v3 Linux host for proved binaries.",
    }


def _check_ram_and_wslconfig(platform_name: str, home_dir: Path) -> dict[str, str]:
    if platform_name == "win32":
        wslcfg = home_dir / ".wslconfig"
        if not wslcfg.is_file():
            return {
                "id": "memory_wslconfig",
                "status": "WARN",
                "message": f"~/.wslconfig not found at {wslcfg}",
                "hint": "Add `[wsl2]\\nmemory=16GB` (or higher) in ~/.wslconfig; `rattle theorem` peaks around 12.5 GB RSS.",
            }
        try:
            txt = wslcfg.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            return {"id": "memory_wslconfig", "status": "WARN", "message": f"cannot read .wslconfig: {exc}", "hint": ""}
        m = WSLCONFIG_MEM_RE.search(txt)
        if not m:
            return {
                "id": "memory_wslconfig",
                "status": "WARN",
                "message": ".wslconfig present without explicit `memory=` ceiling",
                "hint": "Set `memory=16GB` or higher under `[wsl2]` to avoid OOM kills during `rattle theorem`.",
            }
        val = float(m.group(1))
        unit = m.group(2).lower()
        gb = val / 1024.0 if unit.startswith("m") else val
        if gb < MIN_RECOMMENDED_RAM_GB:
            return {
                "id": "memory_wslconfig",
                "status": "WARN",
                "message": f".wslconfig memory={gb:.1f}GB is below recommended {MIN_RECOMMENDED_RAM_GB:.0f}GB",
                "hint": "Increase `memory=` in ~/.wslconfig to >= 16GB or pass `--max-mem-gb`.",
            }
        return {"id": "memory_wslconfig", "status": "OK", "message": f".wslconfig memory={gb:.1f}GB", "hint": ""}

    if platform_name.startswith("linux"):
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            try:
                for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        gb = kb / (1024.0 * 1024.0)
                        if gb < MIN_RECOMMENDED_RAM_GB:
                            return {
                                "id": "memory_wslconfig",
                                "status": "WARN",
                                "message": f"Available Linux RAM {gb:.1f}GB < {MIN_RECOMMENDED_RAM_GB:.0f}GB recommended",
                                "hint": "Single-crate `rattle theorem` peaks near 12.5 GB RSS; avoid parallel `--jobs > 1`.",
                            }
                        return {"id": "memory_wslconfig", "status": "OK", "message": f"Linux RAM={gb:.1f}GB", "hint": ""}
            except (OSError, ValueError):
                pass
    return {"id": "memory_wslconfig", "status": "OK", "message": "memory check skipped on this platform", "hint": ""}


def _check_wsl_9p_mount(workspace_dir: Path, platform_name: str, is_wsl: bool | None = None) -> dict[str, str]:
    ws_posix = workspace_dir.resolve().as_posix()
    in_wsl = is_wsl
    if in_wsl is None and platform_name.startswith("linux"):
        try:
            in_wsl = "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            in_wsl = False
    if in_wsl and re.match(r"^/mnt/[a-zA-Z](/|$)", ws_posix):
        return {
            "id": "wsl_9p_mount",
            "status": "WARN",
            "message": f"workspace sits on WSL2 9p mount ({ws_posix})",
            "hint": "Move heavy Rattle builds/caches onto native Linux ext4 (e.g. ~/src/...) for 5-10x faster I/O.",
        }
    return {"id": "wsl_9p_mount", "status": "OK", "message": f"workspace path {ws_posix} is not on slow WSL2 9p mount", "hint": ""}


def _check_git_autocrlf(workspace_dir: Path, autocrlf_override: str | None = None) -> dict[str, str]:
    val = autocrlf_override
    if val is None:
        try:
            git_exe = resolve_system_binary("git")
            proc = subprocess.run(
                [git_exe, "config", "--get", "core.autocrlf"],
                cwd=workspace_dir if workspace_dir.is_dir() else None,
                capture_output=True,
                text=True,
                check=False,
            )
            val = proc.stdout.strip().lower() if proc.returncode == 0 else ""
        except (FileNotFoundError, OSError):
            return {"id": "git_autocrlf", "status": "WARN", "message": "git not found; skipped core.autocrlf check", "hint": ""}
    if val.lower() == "true":
        return {
            "id": "git_autocrlf",
            "status": "WARN",
            "message": "git core.autocrlf=true detected",
            "hint": "Run `git config core.autocrlf input` or add `*.antt text eol=lf` in .gitattributes; AnTT rejects CR (U+000D).",
        }
    return {"id": "git_autocrlf", "status": "OK", "message": f"git core.autocrlf={val or 'unset/false'}", "hint": ""}


def _check_antt_crlf(workspace_dir: Path) -> dict[str, str]:
    bad: list[str] = []
    if workspace_dir.is_dir() and not _is_symlink_or_junction(workspace_dir):
        for rel, path in walk_workspace_files(workspace_dir):
            if path.suffix.lower() != ".antt":
                continue
            try:
                if path.stat().st_size > MAX_INTEL_FILE_BYTES:
                    bad.append(f"{rel} (>2 MiB)")
                    continue
                if b"\r" in path.read_bytes():
                    bad.append(rel)
            except OSError:
                continue
    if bad:
        sample = ", ".join(bad[:5]) + ("..." if len(bad) > 5 else "")
        return {
            "id": "antt_crlf",
            "status": "FAIL",
            "message": f"{len(bad)} .antt file(s) contain CR (\\r) bytes: {sample}",
            "hint": "Convert .antt files to Unix LF endings; AnTT's lexer fails on U+000D.",
        }
    return {"id": "antt_crlf", "status": "OK", "message": "all workspace .antt files use clean LF endings", "hint": ""}


def _check_windows_reserved_names(workspace_dir: Path) -> dict[str, str]:
    bad: list[str] = []
    if workspace_dir.is_dir() and not _is_symlink_or_junction(workspace_dir):
        for rel, _ in walk_workspace_files(workspace_dir):
            for seg in rel.split("/"):
                stem = seg.lower().split(".", 1)[0]
                if stem in WINDOWS_RESERVED_DEVICE_NAMES:
                    bad.append(rel)
                    break
    if bad:
        sample = ", ".join(bad[:5])
        return {
            "id": "windows_reserved_names",
            "status": "FAIL",
            "message": f"Windows reserved device filename(s) found: {sample}",
            "hint": "Rename files avoiding CON/PRN/AUX/NUL/COM1-9/LPT1-9 for cross-platform safety.",
        }
    return {"id": "windows_reserved_names", "status": "OK", "message": "zero Windows reserved device filenames in workspace", "hint": ""}


def _check_toolchain(
    workspace_dir: Path,
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
    platform_name: str = sys.platform,
) -> dict[str, str]:
    layout = resolve_toolchain_layout(env=env, home_dir=home_dir)
    rattle_p = Path(layout.rattle_bin)
    antt_p = Path(layout.antt_core_bin)
    try:
        rattle_sha = compute_file_sha256(rattle_p) if (_safe_is_file(rattle_p) and not _is_symlink_or_junction(rattle_p)) else None
    except OSError:
        rattle_sha = None
    try:
        antt_sha = compute_file_sha256(antt_p) if (_safe_is_file(antt_p) and not _is_symlink_or_junction(antt_p)) else None
    except OSError:
        antt_sha = None

    lock_path = workspace_dir / "Scales.lock"
    pinned_rattle: str | None = None
    pinned_antt: str | None = None
    if lock_path.is_file() and not _is_symlink_or_junction(lock_path):
        meta = parse_lockfile_security(lock_path)
        lock_errs: list[str] = list(meta.get("errors", []))  # type: ignore[arg-type]
        if lock_errs:
            return {
                "id": "toolchain_sha256",
                "status": "FAIL",
                "message": lock_errs[0],
                "hint": "Repair malformed Scales.lock before building or attesting.",
            }
        if isinstance(meta.get("rattle_toolchain_sha256"), str):
            pinned_rattle = str(meta["rattle_toolchain_sha256"])
        if isinstance(meta.get("antt_core_sha256"), str):
            pinned_antt = str(meta["antt_core_sha256"])
        if pinned_rattle is not None and rattle_sha is not None and rattle_sha != pinned_rattle:
            return {
                "id": "toolchain_sha256",
                "status": "FAIL",
                "message": f"rattle ({layout.rattle_source}: {layout.rattle_bin}) SHA-256 {rattle_sha[:16]}... != Scales.lock pin {pinned_rattle[:16]}...",
                "hint": "Switch to the pinned Rattle toolchain or update Scales.lock intentionally.",
            }
        if pinned_antt is not None and antt_sha is not None and antt_sha != pinned_antt:
            return {
                "id": "toolchain_sha256",
                "status": "FAIL",
                "message": f"antt-core ({layout.antt_core_source}: {layout.antt_core_bin}) SHA-256 {antt_sha[:16]}... != Scales.lock pin {pinned_antt[:16]}...",
                "hint": "Switch to the pinned antt-core binary or update Scales.lock intentionally.",
            }
    if rattle_sha is None and layout.rattle_source == "source_bootstrap" and platform_name == "win32":
        return {
            "id": "toolchain_sha256",
            "status": "OK",
            "message": f"Windows host will delegate to WSL2/Docker (`rattle`={layout.rattle_bin}, `antt-core`={layout.antt_core_bin})",
            "hint": "Run `scales env-check` inside WSL2 or set RATTLE_HOME / ~/.rattle to inspect Linux toolchain SHA-256 directly.",
        }
    if rattle_sha is None:
        return {
            "id": "toolchain_sha256",
            "status": "FAIL" if pinned_rattle is not None else "WARN",
            "message": f"rattle binary not found locally at {layout.rattle_bin} (source={layout.rattle_source})",
            "hint": "Install via rattleup into ~/.rattle, set RATTLE_HOME/RATTLE_BIN, or bootstrap from source.",
        }
    if pinned_antt is not None and antt_sha is None:
        return {
            "id": "toolchain_sha256",
            "status": "FAIL",
            "message": f"Scales.lock pins antt_core_sha256, but antt-core not found at {layout.antt_core_bin}",
            "hint": "Set ANTT_CORE_BIN or install antt-core in the active toolchain root.",
        }
    antt_desc = f"antt-core={antt_sha[:12]}..." if antt_sha else f"antt-core=missing({layout.antt_core_bin})"
    return {
        "id": "toolchain_sha256",
        "status": "OK",
        "message": f"rattle ({layout.rattle_source}) sha256={rattle_sha[:12]}..., {antt_desc}",
        "hint": "",
    }


def run_env_check(
    workspace_dir: Path,
    *,
    platform_name: str | None = None,
    home_dir: Path | None = None,
    env: dict[str, str] | None = None,
    cpuinfo_text: str | None = None,
    is_wsl: bool | None = None,
    autocrlf_override: str | None = None,
) -> dict[str, object]:
    """Run all read-only environment and WSL2 preflight checks."""
    plat = platform_name or sys.platform
    home = home_dir or Path.home()
    checks = [
        _check_avx2(plat, cpuinfo_text=cpuinfo_text),
        _check_ram_and_wslconfig(plat, home),
        _check_wsl_9p_mount(workspace_dir, plat, is_wsl=is_wsl),
        _check_git_autocrlf(workspace_dir, autocrlf_override=autocrlf_override),
        _check_antt_crlf(workspace_dir),
        _check_windows_reserved_names(workspace_dir),
        _check_toolchain(workspace_dir, env=env, home_dir=home, platform_name=plat),
    ]
    passed = all(c["status"] != "FAIL" for c in checks)
    return {
        "tool": f"{APP_NAME} env-check",
        "workspace": str(workspace_dir),
        "passed": passed,
        "checks": checks,
    }


def format_env_check_text(report: dict[str, object]) -> str:
    lines = [f"[{report['tool']}] workspace={report['workspace']}"]
    for item in list(report["checks"]):  # type: ignore[arg-type]
        lines.append(f"  [{item['status']}] {item['id']}: {item['message']}")
        if item.get("hint"):
            lines.append(f"        hint: {item['hint']}")
    summary = "PASS" if report["passed"] else "FAIL"
    lines.append(f"Result: {summary}")
    return "\n".join(lines)
