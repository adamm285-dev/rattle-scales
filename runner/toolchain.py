"""Toolchain auto-detection (~/.rattle / $RATTLE_HOME), hermetic compiler env, relative-path reproducibility, and --if-io-tests handling."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from runner.os_layer import (
    APP_NAME,
    _is_symlink_or_junction,
    _safe_is_dir,
    resolve_system_binary,
)

DEFAULT_SOURCE_RATTLE_BIN = "/root/src/rattle/rattle/build/rattle"
DEFAULT_SOURCE_STAGE1_BIN = "/root/src/rattle/rattle/build/stage1/bootstrap"
DEFAULT_SOURCE_ANTT_CORE_BIN = "/root/src/rattle/antt/target/release/antt-core"
DEFAULT_GLIBC_TUNABLES = "glibc.malloc.mmap_threshold=131072"

_HERMETIC_ALLOWED_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "WSLENV",
        "TERM",
    }
)


@dataclass(frozen=True)
class ToolchainLayout:
    rattle_bin: str
    rattle_source: str
    stage1_bin: str
    antt_core_bin: str
    antt_core_source: str
    antt_bin: str | None = None
    checked_logic: str | None = None
    library_dir: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _is_safe_contained(cand: Path, container_root: Path, *, want_dir: bool) -> bool:
    """Return True if cand is an existing file/dir whose resolved target stays inside container_root."""
    try:
        if not (cand.is_dir() if want_dir else cand.is_file()):
            return False
        root_res = container_root.resolve()
        cand_res = cand.resolve()
        cand_res.relative_to(root_res)
        return True
    except (OSError, ValueError):
        return False


def _version_sort_key(name: str) -> list[tuple[int, int | str]]:
    """Natural numeric sort key so `0.10.0` sorts newer than `0.9.0`."""
    parts = re.split(r"(\d+)", name)
    key: list[tuple[int, int | str]] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((0, part.lower()))
    return key


def _probe_root_binary(root: Path, names: tuple[str, ...]) -> Path | None:
    """Search `<root>/current/bin`, `<root>/bin`, `<root>/rattle/build`, `<root>`, and newest `<root>/toolchains/*/bin` safely."""
    if not _safe_is_dir(root):
        return None
    search_dirs: list[Path] = [root / "current" / "bin", root / "bin", root / "rattle" / "build", root]
    tc_dir = root / "toolchains"
    if _safe_is_dir(tc_dir) and not _is_symlink_or_junction(tc_dir):
        try:
            subdirs = sorted((p for p in tc_dir.iterdir() if _safe_is_dir(p)), key=lambda p: _version_sort_key(p.name), reverse=True)
            for sd in subdirs:
                search_dirs.append(sd / "bin")
                search_dirs.append(sd)
        except OSError:
            pass
    for sdir in search_dirs:
        for nm in names:
            cand = sdir / nm
            if _is_safe_contained(cand, root, want_dir=False):
                return cand
    return None


def _probe_root_dir(root: Path, names: tuple[str, ...]) -> Path | None:
    if not _safe_is_dir(root):
        return None
    search_bases: list[Path] = [root / "current", root]
    tc_dir = root / "toolchains"
    if _safe_is_dir(tc_dir) and not _is_symlink_or_junction(tc_dir):
        try:
            subdirs = sorted((p for p in tc_dir.iterdir() if _safe_is_dir(p)), key=lambda p: _version_sort_key(p.name), reverse=True)
            search_bases.extend(subdirs)
        except OSError:
            pass
    for base in search_bases:
        for nm in names:
            cand = base / nm
            if _is_safe_contained(cand, root, want_dir=True):
                return cand
    return None


def resolve_toolchain_layout(
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
    platform_name: str | None = None,
) -> ToolchainLayout:
    """Auto-detect prebuilt `~/.rattle` (`rattleup`) / `$RATTLE_HOME` / PATH / source-bootstrap coherently from one root."""
    env_map = env if env is not None else dict(os.environ)
    home = home_dir if home_dir is not None else Path.home()
    plat = platform_name or sys.platform

    rattle_home_raw = env_map.get("RATTLE_HOME", "").strip()
    rattle_home = Path(rattle_home_raw) if rattle_home_raw else None
    dot_rattle = home / ".rattle"

    def _find_tool(
        env_key: str,
        bin_names: tuple[str, ...],
        fallback: str | None,
        *,
        preferred_root: tuple[Path, str] | None = None,
    ) -> tuple[str | None, str]:
        explicit = env_map.get(env_key, "").strip()
        if explicit:
            return explicit, "env"
        if preferred_root is not None:
            proot, psrc = preferred_root
            hit = _probe_root_binary(proot, bin_names)
            if hit is not None:
                return str(hit), psrc
            return fallback, "source_bootstrap"
        if rattle_home is not None:
            hit = _probe_root_binary(rattle_home, bin_names)
            if hit is not None:
                return str(hit), "rattle_home"
        hit = _probe_root_binary(dot_rattle, bin_names)
        if hit is not None:
            return str(hit), "prebuilt_dot_rattle"
        if plat.startswith("linux") or plat == "darwin":
            for bn in bin_names:
                try:
                    found = resolve_system_binary(bn, env=env_map, platform_name=plat)
                    return found, "path"
                except FileNotFoundError:
                    pass
        return fallback, "source_bootstrap"

    rattle_bin, rattle_src = _find_tool("RATTLE_BIN", ("rattle",), DEFAULT_SOURCE_RATTLE_BIN)
    # Keep sibling tools coherent with the chosen root (never silently mix RATTLE_HOME rattle with ~/.rattle antt-core)
    chosen_root: tuple[Path, str] | None = None
    if rattle_src == "rattle_home" and rattle_home is not None:
        chosen_root = (rattle_home, "rattle_home")
    elif rattle_src == "prebuilt_dot_rattle":
        chosen_root = (dot_rattle, "prebuilt_dot_rattle")

    stage1_bin, _ = _find_tool(
        "RATTLE_STAGE1_BIN", ("bootstrap", "rattle-stage1"), DEFAULT_SOURCE_STAGE1_BIN, preferred_root=chosen_root
    )
    antt_core_bin, antt_core_src = _find_tool(
        "ANTT_CORE_BIN", ("antt-core",), DEFAULT_SOURCE_ANTT_CORE_BIN, preferred_root=chosen_root
    )
    antt_bin, _ = _find_tool("ANTT_BIN", ("antt",), None, preferred_root=chosen_root)

    dir_roots = [chosen_root[0]] if chosen_root is not None else [r for r in (rattle_home, dot_rattle) if r is not None]
    checked_logic = env_map.get("SCALES_CHECKED_LOGIC", "").strip() or None
    if checked_logic is None:
        for root in dir_roots:
            hit = _probe_root_dir(root, ("checked-logic", "logic"))
            if hit is not None:
                checked_logic = str(hit)
                break

    library_dir = env_map.get("RATTLE_LIBRARY_DIR", "").strip() or None
    if library_dir is None:
        for root in dir_roots:
            hit = _probe_root_dir(root, ("library", "lib"))
            if hit is not None:
                library_dir = str(hit)
                break

    return ToolchainLayout(
        rattle_bin=rattle_bin or DEFAULT_SOURCE_RATTLE_BIN,
        rattle_source=rattle_src,
        stage1_bin=stage1_bin or DEFAULT_SOURCE_STAGE1_BIN,
        antt_core_bin=antt_core_bin or DEFAULT_SOURCE_ANTT_CORE_BIN,
        antt_core_source=antt_core_src,
        antt_bin=antt_bin,
        checked_logic=checked_logic,
        library_dir=library_dir,
    )


def build_hermetic_compiler_env(
    base_env: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    glibc_tunables: str | None = DEFAULT_GLIBC_TUNABLES,
) -> dict[str, str]:
    """Build a scrubbed, reproducible compiler environment (deterministic locale/TZ + GLIBC_TUNABLES, zero LD_*/MALLOC_*)."""
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {}
    for k, v in src.items():
        if k.upper() in _HERMETIC_ALLOWED_ENV_KEYS:
            clean[k] = v
    clean["LANG"] = "C"
    clean["LC_ALL"] = "C"
    clean["TZ"] = "UTC"
    if glibc_tunables:
        clean["GLIBC_TUNABLES"] = glibc_tunables
    if extra_env:
        for k, v in extra_env.items():
            ku = k.upper()
            if ku.startswith(("LD_", "MALLOC_", "DYLD_")) or ku in ("BASH_ENV", "ENV", "IFS", "GCONV_PATH"):
                raise ValueError(f"{APP_NAME}: refusing unsafe env override in hermetic compiler env: {k!r}")
            clean[k] = v
    return clean


def _relativize_single_path(raw: str, ws_resolved: Path) -> str:
    if not raw:
        return raw
    p = Path(raw)
    if not p.is_absolute():
        return raw
    try:
        rel = p.resolve().relative_to(ws_resolved)
    except (OSError, ValueError):
        return raw
    rel_posix = rel.as_posix()
    return "." if rel_posix == "" else rel_posix


def relativize_rattle_argv(tokens: list[str], workspace_dir: Path | None) -> list[str]:
    """Convert workspace-internal absolute paths in `rattle` argv into POSIX relative paths for bit-for-bit reproducibility."""
    if not tokens or workspace_dir is None:
        return list(tokens)
    try:
        ws_res = workspace_dir.resolve()
    except OSError:
        return list(tokens)
    out: list[str] = [tokens[0]]
    for tok in tokens[1:]:
        if "=" in tok and not tok.startswith("-"):
            lhs, rhs = tok.split("=", 1)
            out.append(f"{lhs}={_relativize_single_path(rhs, ws_res)}")
        elif tok.startswith("--") and "=" in tok:
            flag, val = tok.split("=", 1)
            out.append(f"{flag}={_relativize_single_path(val, ws_res)}")
        elif not tok.startswith("-"):
            out.append(_relativize_single_path(tok, ws_res))
        else:
            out.append(tok)
    return out


def check_if_io_tests_output(tokens: list[str], workspace_dir: Path) -> str | None:
    """Detect upstream Rattle's 0-byte `--if-io-tests` output sentinel without treating it as a corrupted artifact."""
    if "--if-io-tests" not in tokens and not any(t.startswith("--if-io-tests=") for t in tokens):
        return None
    out_target: str | None = None
    for idx, tok in enumerate(tokens):
        if tok == "--output" and idx + 1 < len(tokens):
            out_target = tokens[idx + 1]
            break
        if tok.startswith("--output="):
            out_target = tok.split("=", 1)[1]
            break
    if not out_target:
        return None
    out_path = Path(out_target)
    if not out_path.is_absolute():
        out_path = workspace_dir / out_path
    if _is_symlink_or_junction(out_path):
        raise ValueError(f"{APP_NAME}: refusing symlink --if-io-tests output: {out_path}")
    if not out_path.is_file():
        return "MISSING"
    return "NO_IO_TESTS" if out_path.stat().st_size == 0 else "HAS_IO_TESTS"
