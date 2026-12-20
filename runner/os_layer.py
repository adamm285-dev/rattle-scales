"""Dumb cross-platform OS glue for Scales (backend detection, cache gc, hardened fetch, scales new)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
from collections.abc import Callable
from pathlib import Path

APP_NAME = "scales"
DEFAULT_WSL_DISTRO = "rattle-ubuntu"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_CRATE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
CACHE_MARKER = ".scales_cache_dir"
SAFE_CACHE_DIR_NAMES = frozenset({".scales", "scales-cache"})
TOP_LEVEL_EXCLUDE_DIRS = frozenset({".git", "build", "target", "__pycache__", ".venv"})
HASH_CHUNK_BYTES = 65536
MAX_TREE_FILE_BYTES = 64 * 1024 * 1024
MAX_EXPORT_FILES = 10_000
MAX_EXPORT_TOTAL_BYTES = 256 * 1024 * 1024
ALLOWED_GIT_FILE_MODES = frozenset({"100644", "100755"})
WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "com1",
        "com2",
        "com3",
        "com4",
        "com5",
        "com6",
        "com7",
        "com8",
        "com9",
        "lpt1",
        "lpt2",
        "lpt3",
        "lpt4",
        "lpt5",
        "lpt6",
        "lpt7",
        "lpt8",
        "lpt9",
    }
)
_GIT_SAFE_OPTS = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "submodule.recurse=false",
)
_SCRUB_ENV_PREFIXES = ("GIT_", "LD_", "MALLOC_", "DYLD_")
_SCRUB_ENV_EXACT = frozenset(
    {
        "SSH_ASKPASS",
        "ASKPASS",
        "BASH_ENV",
        "ENV",
        "IFS",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "GLIBC_TUNABLES",
        "HOSTALIASES",
        "RES_OPTIONS",
        "PROMPT_COMMAND",
    }
)


def detect_backend(
    env_backend: str | None = None,
    platform_name: str | None = None,
    rattle_on_path: bool | None = None,
) -> str:
    """Auto-detect SCALES_BACKEND=native|wsl|docker."""
    explicit = (env_backend if env_backend is not None else os.environ.get("SCALES_BACKEND", "")).strip().lower()
    if explicit in ("native", "wsl", "docker"):
        return explicit
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        return "native"
    if plat in ("win32", "cygwin", "msys"):
        return "wsl"
    if plat == "darwin":
        has_rattle = rattle_on_path if rattle_on_path is not None else (shutil.which("rattle") is not None)
        return "native" if has_rattle else "docker"
    return "docker"


def get_cache_dir(
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
) -> Path:
    """Resolve Scales cache dir: explicit env overrides -> legacy ~/.scales if present -> OS-native cache dir."""
    env_map = env if env is not None else os.environ
    if env_cache := env_map.get("SCALES_CACHE_DIR"):
        return Path(env_cache)
    if env_home := env_map.get("SCALES_HOME"):
        return Path(env_home) / "cache"
    home = home_dir or Path.home()
    legacy = home / ".scales"
    if legacy.exists():
        return legacy / "cache"
    plat = platform_name or sys.platform
    if plat in ("win32", "cygwin", "msys"):
        local_app = env_map.get("LOCALAPPDATA", "").strip()
        base = Path(local_app) if local_app else (home / "AppData" / "Local")
        return base / APP_NAME / "Cache"
    if plat == "darwin":
        return home / "Library" / "Caches" / APP_NAME
    xdg = env_map.get("XDG_CACHE_HOME", "").strip()
    if xdg and (xdg.startswith("/") or Path(xdg).is_absolute()):
        return Path(xdg) / APP_NAME
    return home / ".cache" / APP_NAME


def resolve_system_binary(
    name: str,
    *,
    env: dict[str, str] | None = None,
    platform_name: str | None = None,
) -> str:
    """Resolve a bare system executable (`wsl`, `docker`, `git`) without searching CWD (prevents Windows CWE-427 hijack)."""
    if not name or "/" in name or "\\" in name or Path(name).is_absolute():
        return name
    env_map = env if env is not None else os.environ
    plat = platform_name or sys.platform
    is_win = plat in ("win32", "cygwin", "msys")

    if is_win and name.lower() in ("wsl", "wsl.exe"):
        sys_root = env_map.get("SystemRoot") or env_map.get("WINDIR") or r"C:\Windows"
        sys32_wsl = Path(sys_root) / "System32" / "wsl.exe"
        if sys32_wsl.is_file() and not _is_symlink_or_junction(sys32_wsl):
            return str(sys32_wsl)

    try:
        cwd_norm = os.path.normcase(str(Path.cwd().resolve()))
    except OSError:
        cwd_norm = ""

    path_sep = ";" if is_win else os.pathsep
    raw_path = env_map.get("PATH", "")
    if is_win:
        # Prefer compiled binaries (.exe/.com) over .bat/.cmd scripts to avoid cmd.exe BatBadBut arg-parsing injection
        candidates = [name] if Path(name).suffix else [name + ".exe", name + ".com"]
    else:
        candidates = [name]

    for entry in raw_path.split(path_sep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned in (".", "./", ".\\"):
            continue
        dir_p = Path(cleaned)
        if not dir_p.is_absolute():
            continue
        try:
            dir_norm = os.path.normcase(str(dir_p.resolve()))
        except OSError:
            continue
        if cwd_norm and dir_norm == cwd_norm:
            continue
        for cand_name in candidates:
            cand = dir_p / cand_name
            if not _safe_is_file(cand):
                continue
            try:
                target_parent = os.path.normcase(str(cand.resolve().parent))
            except OSError:
                continue
            if cwd_norm and target_parent == cwd_norm:
                continue
            if is_win or os.access(cand, os.X_OK):
                return str(cand)
    raise FileNotFoundError(f"{APP_NAME}: system binary {name!r} not found in safe PATH (excluding CWD)")


def _safe_is_file(path: Path) -> bool:
    """Return True iff path is an existing file, treating PermissionError/OSError (e.g. unreadable /root) as False."""
    try:
        return path.is_file()
    except OSError:
        return False


def _safe_is_dir(path: Path) -> bool:
    """Return True iff path is an existing directory, treating PermissionError/OSError as False."""
    try:
        return path.is_dir()
    except OSError:
        return False


def _is_symlink_or_junction(path: Path) -> bool:
    """Detect POSIX symlinks AND Windows NTFS junctions / reparse points."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(str(path)):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(str(path))
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_attr)


def _validate_private_dir_security(target: Path, *, allow_missing: bool) -> None:
    """Fail closed on symlinks/junctions (including trailing-slash lstat & Scales parent dirs), non-dirs, and POSIX wrong-UID/group-writable dirs."""
    # Path(target) strips any trailing slash/dot so POSIX lstat never follows a leaf symlink.
    norm = Path(target)
    if _is_symlink_or_junction(norm):
        raise ValueError(f"{APP_NAME}: refusing symlink or junction cache directory: {target}")
    # Also reject a symlinked/junctioned Scales-owned parent container (e.g. ~/.scales or %LOCALAPPDATA%/scales)
    parent = norm.parent
    if parent != norm and parent.name.lower() in (".scales", APP_NAME) and _is_symlink_or_junction(parent):
        raise ValueError(f"{APP_NAME}: refusing symlink or junction parent cache directory: {parent}")
    try:
        st = os.lstat(str(norm))
    except FileNotFoundError:
        if allow_missing:
            return
        raise ValueError(f"{APP_NAME}: target directory missing: {target}") from None
    except OSError as exc:
        raise ValueError(f"{APP_NAME}: cannot inspect directory {target}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{APP_NAME}: refusing non-directory cache path: {target}")
    if os.name == "posix" and hasattr(os, "geteuid"):
        uid = os.geteuid()
        if st.st_uid != uid:
            raise ValueError(f"{APP_NAME}: refusing cache directory owned by uid {st.st_uid} (expected {uid}): {target}")
        mode = st.st_mode & 0o777
        if mode & 0o022:
            raise ValueError(f"{APP_NAME}: refusing group/world-writable cache directory (mode {mode:04o}): {target}")


def ensure_cache_dir(cache_dir: Path | None = None) -> Path:
    target = Path(cache_dir) if cache_dir is not None else get_cache_dir()
    _validate_private_dir_security(target, allow_missing=True)
    if not target.exists():
        target.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(target, 0o700)
    _validate_private_dir_security(target, allow_missing=False)
    marker = target / CACHE_MARKER
    if _is_symlink_or_junction(marker):
        raise ValueError(f"{APP_NAME}: refusing symlink cache marker: {marker}")
    if not marker.exists():
        marker.write_text("scales-cache\n", encoding="utf-8", newline="\n")
    return target


def cache_gc(cache_dir: Path | None = None) -> int:
    target = Path(cache_dir) if cache_dir is not None else get_cache_dir()
    # Reject symlinks/junctions BEFORE resolving so a symlink to `/` or `/tmp` is caught as a symlink.
    if _is_symlink_or_junction(target):
        raise ValueError(f"{APP_NAME}: refusing symlink or junction cache directory: {target}")
    parent = target.parent
    if parent != target and parent.name.lower() in (".scales", APP_NAME) and _is_symlink_or_junction(parent):
        raise ValueError(f"{APP_NAME}: refusing symlink or junction parent cache directory: {parent}")
    resolved = target.resolve()
    if len(resolved.parts) <= 2:
        raise ValueError(f"{APP_NAME}: refusing cache_gc on shallow/root path: {target}")
    if resolved == Path.home().resolve():
        raise ValueError(f"{APP_NAME}: refusing cache_gc on home directory: {target}")
    _validate_private_dir_security(target, allow_missing=True)
    if not target.exists():
        return 0
    _validate_private_dir_security(target, allow_missing=False)
    marker = target / CACHE_MARKER
    has_marker = (not marker.is_symlink()) and marker.is_file()
    if not has_marker and resolved.name not in SAFE_CACHE_DIR_NAMES:
        raise ValueError(
            f"{APP_NAME}: refusing cache_gc on unmarked non-cache directory (missing {CACHE_MARKER}): {target}"
        )
    removed = 0
    for child in list(target.iterdir()):
        if child.name == CACHE_MARKER:
            continue
        if _is_symlink_or_junction(child):
            if child.is_symlink():
                child.unlink(missing_ok=True)
            else:
                try:
                    os.rmdir(child)
                except OSError:
                    child.unlink(missing_ok=True)
        elif child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink(missing_ok=True)
        removed += 1
    return removed


def walk_workspace_files(
    root: Path,
    exclude_top_dirs: frozenset[str] = TOP_LEVEL_EXCLUDE_DIRS,
    include_symlinks: bool = False,
) -> list[tuple[str, Path]]:
    """Pruned os.walk excluding top-level build/VCS dirs and never descending into symlinks or Windows NTFS junctions."""
    if _is_symlink_or_junction(root):
        return []
    root_str = str(root)
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        dp_base = Path(dirpath)
        raw_dirs = (
            [d for d in sorted(dirnames) if d not in exclude_top_dirs]
            if dirpath == root_str
            else [d for d in sorted(dirnames) if d != ".git"]
        )
        kept_dirs: list[str] = []
        for d in raw_dirs:
            cand_dir = dp_base / d
            if _is_symlink_or_junction(cand_dir):
                if include_symlinks:
                    entries.append((cand_dir.relative_to(root).as_posix(), cand_dir))
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            p = dp_base / fname
            is_link = _is_symlink_or_junction(p)
            if is_link and not include_symlinks:
                continue
            if is_link or p.is_file():
                rel = p.relative_to(root).as_posix()
                entries.append((rel, p))
    entries.sort(key=lambda item: item[0])
    return entries


def hash_tree(root: Path) -> str:
    """Injective, streaming SHA-256 over regular files and symlink/junction entries (length-framed, excluding .git/)."""
    h = hashlib.sha256()
    entries = walk_workspace_files(root, exclude_top_dirs=frozenset({".git"}), include_symlinks=True)
    for rel_str, p in entries:
        rel_bytes = rel_str.encode("utf-8")
        if _is_symlink_or_junction(p):
            try:
                link_target = os.readlink(p).encode("utf-8")
            except OSError:
                link_target = b"<reparse>"
            h.update(f"L:{len(rel_bytes)}:".encode("ascii") + rel_bytes)
            h.update(f":{len(link_target)}:".encode("ascii") + link_target + b"\n")
            continue
        size = p.stat().st_size
        if size > MAX_TREE_FILE_BYTES:
            raise ValueError(f"{APP_NAME}: file exceeds max tree hash size ({size} > {MAX_TREE_FILE_BYTES}): {rel_str}")
        h.update(f"F:{len(rel_bytes)}:".encode("ascii") + rel_bytes)
        h.update(f":{size}:".encode("ascii"))
        with p.open("rb") as fh:
            while chunk := fh.read(HASH_CHUNK_BYTES):
                h.update(chunk)
        h.update(b"\n")
    return h.hexdigest()


def is_pinned_sha40(rev: str) -> bool:
    return bool(SHA40_RE.match(rev))


def validate_git_url(url: str, allow_local: bool = False) -> None:
    """Reject non-https URLs and option-injection strings like --upload-pack=..."""
    if not url or url.startswith("-") or any(c.isspace() for c in url):
        raise ValueError(f"{APP_NAME}: unsafe git URL rejected: {url!r}")
    if url.startswith("https://"):
        return
    if allow_local and Path(url).exists():
        return
    raise ValueError(f"{APP_NAME}: only https:// git URLs are allowed: {url!r}")


def scrub_git_env(allow_local: bool = False, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a hardened environment for git subprocesses (scrubs GIT_*/LD_*/MALLOC_* and locks protocols/hooks)."""
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {}
    for k, v in src.items():
        ku = k.upper()
        if any(ku.startswith(pfx) for pfx in _SCRUB_ENV_PREFIXES):
            continue
        if ku in _SCRUB_ENV_EXACT:
            continue
        clean[k] = v
    clean["GIT_TERMINAL_PROMPT"] = "0"
    clean["GIT_CONFIG_NOSYSTEM"] = "1"
    clean["GIT_CONFIG_GLOBAL"] = os.devnull
    clean["GIT_ALLOW_PROTOCOL"] = "https:file" if allow_local else "https"
    clean["GIT_LFS_SKIP_SMUDGE"] = "1"
    return clean


def validate_export_rel_path(rel_path: str) -> list[str]:
    """Validate an exported tree relative path against traversal, .git components, NTFS ADS, and Windows reserved names."""
    if not rel_path:
        raise ValueError(f"{APP_NAME}: empty path rejected in export")
    if "\\" in rel_path or rel_path.startswith("/") or rel_path.endswith("/"):
        raise ValueError(f"{APP_NAME}: unsafe path separator rejected in export: {rel_path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path):
        raise ValueError(f"{APP_NAME}: control character rejected in export path: {rel_path!r}")
    if re.match(r"^[A-Za-z]:", rel_path):
        raise ValueError(f"{APP_NAME}: drive-qualified path rejected in export: {rel_path!r}")
    parts = rel_path.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise ValueError(f"{APP_NAME}: traversal segment rejected in export path: {rel_path!r}")
        if ":" in seg:
            raise ValueError(f"{APP_NAME}: colon/ADS segment rejected in export path: {rel_path!r}")
        if seg.endswith((" ", ".")):
            raise ValueError(f"{APP_NAME}: trailing space/dot segment rejected in export path: {rel_path!r}")
        low = seg.lower()
        if low == ".git" or low.startswith((".git~", "git~")):
            raise ValueError(f"{APP_NAME}: reserved .git path component rejected in export: {rel_path!r}")
        stem = low.split(".", 1)[0]
        if stem in WINDOWS_RESERVED_DEVICE_NAMES:
            raise ValueError(f"{APP_NAME}: Windows reserved device name rejected in export: {rel_path!r}")
    return parts


def parse_git_ls_tree_z(raw_output: bytes) -> list[tuple[str, str, str, list[str]]]:
    """Parse `git ls-tree -r -z` output, rejecting symlinks, submodules, non-blobs, traversal, and case collisions."""
    if not raw_output:
        return []
    entries: list[tuple[str, str, str, list[str]]] = []
    seen_files_lower: set[str] = set()
    seen_dirs_lower: set[str] = set()
    seen_dir_case: dict[str, str] = {}
    for rec in raw_output.split(b"\x00"):
        if not rec:
            continue
        tab_idx = rec.find(b"\t")
        if tab_idx <= 0:
            raise ValueError(f"{APP_NAME}: malformed git ls-tree -z record")
        header = rec[:tab_idx].decode("ascii", errors="strict")
        path_bytes = rec[tab_idx + 1 :]
        try:
            rel_path = path_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{APP_NAME}: non-UTF-8 path rejected in git export") from exc
        h_parts = header.split(" ")
        if len(h_parts) != 3:
            raise ValueError(f"{APP_NAME}: malformed git ls-tree header: {header!r}")
        mode, obj_type, oid = h_parts
        if mode == "120000":
            raise ValueError(f"{APP_NAME}: symlink entry rejected in zero-checkout export: {rel_path!r}")
        if mode == "160000" or obj_type == "commit":
            raise ValueError(f"{APP_NAME}: submodule/gitlink entry rejected in zero-checkout export: {rel_path!r}")
        if obj_type != "blob" or mode not in ALLOWED_GIT_FILE_MODES:
            raise ValueError(
                f"{APP_NAME}: disallowed git tree object ({mode} {obj_type}) rejected in export: {rel_path!r}"
            )
        if not SHA40_RE.match(oid):
            raise ValueError(f"{APP_NAME}: invalid git blob OID in ls-tree: {oid!r}")
        parts = validate_export_rel_path(rel_path)
        norm_file = "/".join(p.lower() for p in parts)
        if norm_file in seen_files_lower or norm_file in seen_dirs_lower:
            raise ValueError(f"{APP_NAME}: case-insensitive path collision rejected in export: {rel_path!r}")
        for depth in range(1, len(parts)):
            exact_dir = "/".join(parts[:depth])
            norm_dir = exact_dir.lower()
            if norm_dir in seen_files_lower:
                raise ValueError(f"{APP_NAME}: file/directory path collision rejected in export: {rel_path!r}")
            prev_exact = seen_dir_case.get(norm_dir)
            if prev_exact is not None and prev_exact != exact_dir:
                raise ValueError(
                    f"{APP_NAME}: case-insensitive directory collision rejected in export: {prev_exact!r} vs {exact_dir!r}"
                )
            seen_dir_case[norm_dir] = exact_dir
            seen_dirs_lower.add(norm_dir)
        seen_files_lower.add(norm_file)
        entries.append((mode, oid, rel_path, parts))
        if len(entries) > MAX_EXPORT_FILES:
            raise ValueError(f"{APP_NAME}: git export exceeds max file limit ({MAX_EXPORT_FILES})")
    return entries


def _check_remote_dep_table(dep_table: object, manifest_label: str, errors: list[str]) -> None:
    if not isinstance(dep_table, dict):
        return
    for dep_name, dep_val in dep_table.items():
        if not isinstance(dep_val, dict):
            continue
        if "path" in dep_val:
            errors.append(
                f"{APP_NAME}: remote-to-local Origin isolation violation in {manifest_label}: "
                f"remote dependency {dep_name!r} cannot declare local `path = {dep_val['path']!r}`"
            )
        has_remote_url = ("git" in dep_val) or ("url" in dep_val)
        for url_key in ("git", "url"):
            if url_key in dep_val:
                uval = dep_val[url_key]
                if not isinstance(uval, str):
                    errors.append(
                        f"{APP_NAME}: remote-to-local Origin isolation violation in {manifest_label}: "
                        f"non-string {url_key} for dependency {dep_name!r}"
                    )
                else:
                    try:
                        validate_git_url(uval, allow_local=False)
                    except ValueError:
                        errors.append(
                            f"{APP_NAME}: remote-to-local Origin isolation violation in {manifest_label}: "
                            f"disallowed {url_key} URL {uval!r} for dependency {dep_name!r} (only https:// allowed)"
                        )
        for float_key in ("branch", "tag"):
            if float_key in dep_val:
                errors.append(
                    f"{APP_NAME}: remote-to-local Origin isolation violation in {manifest_label}: "
                    f"floating git {float_key} {dep_val[float_key]!r} rejected for dependency {dep_name!r}"
                )
        if has_remote_url or "rev" in dep_val:
            rval = dep_val.get("rev")
            if not isinstance(rval, str) or not is_pinned_sha40(rval):
                errors.append(
                    f"{APP_NAME}: remote-to-local Origin isolation violation in {manifest_label}: "
                    f"missing or unpinned 40-hex rev {rval!r} for dependency {dep_name!r}"
                )


def audit_remote_manifest_isolation(root_dir: Path) -> list[str]:
    """Enforce Origin isolation: remote/vendored trees MUST NOT contain symlinks/junctions or declare local `path`/`file://`/floating git deps."""
    errors: list[str] = []
    if _is_symlink_or_junction(root_dir):
        return [f"{APP_NAME}: refusing symlink or junction remote crate directory: {root_dir}"]
    if not root_dir.is_dir():
        return []
    root_str = str(root_dir)
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        dp_base = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            cand_dir = dp_base / d
            if _is_symlink_or_junction(cand_dir):
                rel_d = cand_dir.relative_to(root_dir).as_posix()
                errors.append(f"{APP_NAME}: symlink or junction directory rejected inside remote crate tree: {rel_d}")
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            path = dp_base / fname
            rel = path.relative_to(root_dir).as_posix()
            if _is_symlink_or_junction(path):
                errors.append(f"{APP_NAME}: symlink rejected inside remote crate tree: {rel}")
                continue
            if fname.lower() != "scales.toml":
                continue
            if not path.is_file():
                errors.append(f"{APP_NAME}: non-regular manifest rejected inside remote crate tree: {rel}")
                continue
            try:
                if path.stat().st_size > 2 * 1024 * 1024:
                    errors.append(f"{APP_NAME}: remote manifest exceeds 2 MiB limit: {rel}")
                    continue
                text = path.read_text(encoding="utf-8")
                data = tomllib.loads(text)
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
                errors.append(f"{APP_NAME}: malformed Scales.toml in remote crate {rel}: {exc}")
                continue
            pkg = data.get("package") if isinstance(data.get("package"), dict) else {}
            pkg_root = pkg.get("root")
            if isinstance(pkg_root, str):
                try:
                    validate_export_rel_path(pkg_root.replace("\\", "/"))
                except ValueError as exc:
                    errors.append(f"{APP_NAME}: unsafe package root in remote manifest {rel}: {exc}")
            _check_remote_dep_table(data.get("dependencies"), rel, errors)
            ws_sec = data.get("workspace")
            if isinstance(ws_sec, dict):
                _check_remote_dep_table(ws_sec.get("dependencies"), rel, errors)
            raw_crates = data.get("crate")
            if isinstance(raw_crates, list):
                for item in raw_crates:
                    if not isinstance(item, dict):
                        continue
                    croot = item.get("root")
                    if isinstance(croot, str):
                        try:
                            validate_export_rel_path(croot.replace("\\", "/"))
                        except ValueError as exc:
                            errors.append(f"{APP_NAME}: unsafe inline crate root in remote manifest {rel}: {exc}")
                    _check_remote_dep_table(item.get("dependencies"), rel, errors)
    return errors


def _write_file_exclusive_no_symlink(export_root: Path, parts: list[str], stream, size: int, file_mode: int) -> None:
    """Create parent dirs without following symlinks and stream exact `size` bytes via O_CREAT|O_EXCL."""
    cur = export_root
    if _is_symlink_or_junction(cur):
        raise ValueError(f"{APP_NAME}: refusing symlink export root: {cur}")
    for seg in parts[:-1]:
        cur = cur / seg
        if _is_symlink_or_junction(cur):
            raise ValueError(f"{APP_NAME}: refusing symlink parent dir in export: {cur}")
        if not cur.exists():
            cur.mkdir(mode=0o755)
        elif not cur.is_dir():
            raise ValueError(f"{APP_NAME}: non-directory collision in export path: {cur}")
    target = cur / parts[-1]
    if _is_symlink_or_junction(target):
        raise ValueError(f"{APP_NAME}: refusing symlink target in export: {target}")
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(target), open_flags, file_mode)
    try:
        remaining = size
        while remaining > 0:
            chunk = stream.read(min(HASH_CHUNK_BYTES, remaining))
            if not chunk:
                raise RuntimeError(f"{APP_NAME}: truncated git cat-file blob stream for {'/'.join(parts)}")
            view = memoryview(chunk)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise RuntimeError(f"{APP_NAME}: short write during git blob export for {'/'.join(parts)}")
                view = view[written:]
            remaining -= len(chunk)
    finally:
        os.close(fd)


def _export_blobs_from_bare_repo(
    git_exe: str,
    bare_dir: Path,
    rev: str,
    export_dir: Path,
    git_env: dict[str, str],
) -> int:
    """Export all regular blobs at `rev` from a bare repo via `ls-tree -r -z` + `cat-file --batch` + O_CREAT|O_EXCL."""
    ls_proc = subprocess.run(
        [git_exe, *_GIT_SAFE_OPTS, "-C", str(bare_dir), "ls-tree", "-r", "-z", rev],
        capture_output=True,
        env=git_env,
        check=False,
    )
    if ls_proc.returncode != 0:
        raise RuntimeError(f"{APP_NAME}: git ls-tree failed for {rev}: {ls_proc.stderr.decode('utf-8', 'replace').strip()}")
    entries = parse_git_ls_tree_z(ls_proc.stdout)
    if not entries:
        return 0

    cat_proc = subprocess.Popen(
        [git_exe, *_GIT_SAFE_OPTS, "-C", str(bare_dir), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=git_env,
    )
    assert cat_proc.stdin is not None and cat_proc.stdout is not None and cat_proc.stderr is not None

    feed_err: list[Exception] = []

    def _feed_oids() -> None:
        try:
            assert cat_proc.stdin is not None
            for _, oid, _, _ in entries:
                cat_proc.stdin.write((oid + "\n").encode("ascii"))
            cat_proc.stdin.flush()
        except (OSError, ValueError) as exc:  # pragma: no cover - broken pipe handled by reader error
            feed_err.append(exc)
        finally:
            try:
                assert cat_proc.stdin is not None
                cat_proc.stdin.close()
            except OSError:
                pass

    feeder = threading.Thread(target=_feed_oids, daemon=True)
    feeder.start()
    total_bytes = 0
    try:
        for mode, expected_oid, rel_path, parts in entries:
            hdr_raw = cat_proc.stdout.readline()
            if not hdr_raw:
                raise RuntimeError(f"{APP_NAME}: unexpected EOF from git cat-file --batch on {rel_path}")
            hdr_parts = hdr_raw.decode("ascii", errors="strict").rstrip("\r\n").split(" ")
            if len(hdr_parts) != 3 or hdr_parts[0] != expected_oid or hdr_parts[1] != "blob":
                raise RuntimeError(f"{APP_NAME}: unexpected git cat-file header for {rel_path}: {hdr_raw!r}")
            size = int(hdr_parts[2])
            if size < 0 or size > MAX_TREE_FILE_BYTES:
                raise ValueError(
                    f"{APP_NAME}: exported blob exceeds max file size ({size} > {MAX_TREE_FILE_BYTES}): {rel_path}"
                )
            total_bytes += size
            if total_bytes > MAX_EXPORT_TOTAL_BYTES:
                raise ValueError(
                    f"{APP_NAME}: exported tree exceeds max total size ({total_bytes} > {MAX_EXPORT_TOTAL_BYTES})"
                )
            file_mode = 0o755 if mode == "100755" else 0o644
            _write_file_exclusive_no_symlink(export_dir, parts, cat_proc.stdout, size, file_mode)
            trail = cat_proc.stdout.read(1)
            if trail != b"\n":
                raise RuntimeError(f"{APP_NAME}: malformed trailing delimiter in git cat-file stream for {rel_path}")
    finally:
        try:
            cat_proc.stdout.close()
        except OSError:
            pass
        feeder.join(timeout=5.0)
        stderr_bytes = cat_proc.stderr.read()
        try:
            cat_proc.stderr.close()
        except OSError:
            pass
        rc = cat_proc.wait(timeout=15.0)
    if rc != 0:
        raise RuntimeError(
            f"{APP_NAME}: git cat-file --batch failed (rc={rc}): {stderr_bytes.decode('utf-8', 'replace').strip()}"
        )
    if feed_err:
        raise RuntimeError(f"{APP_NAME}: git cat-file feeder failed: {feed_err[0]}")
    return len(entries)


def export_receipt_path(store_dir: Path, rev: str) -> Path:
    return store_dir / f".{rev}.scales-export.json"


def _write_export_receipt(store_dir: Path, rev: str, tree_hash: str, origin: str, url: str) -> None:
    receipt_p = export_receipt_path(store_dir, rev)
    payload = json.dumps(
        {
            "version": 1,
            "rev": rev,
            "tree_hash": tree_hash,
            "origin": origin,
            "url": url,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".receipt_{rev}_", dir=store_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
        os.replace(tmp_name, receipt_p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def fetch_git_rev(
    url: str,
    rev: str,
    store_dir: Path,
    expected_tree_hash: str | None = None,
    allow_local: bool = False,
    run_fn: Callable[..., int] | None = None,
) -> Path:
    """Hardened zero-checkout Git blob export: bare init (--template=), scrubbed GIT_*, ls-tree -z, cat-file --batch, O_CREAT|O_EXCL, Origin isolation."""
    validate_git_url(url, allow_local=allow_local)
    if not is_pinned_sha40(rev):
        raise ValueError(f"{APP_NAME}: floating branch/tag rejected; rev must be 40-char lowercase hex SHA: {rev!r}")
    if _is_symlink_or_junction(store_dir):
        raise ValueError(f"{APP_NAME}: refusing symlink or junction git store directory: {store_dir}")

    dest = store_dir / rev
    is_local_path = allow_local and (not url.startswith("https://")) and Path(url).exists()
    git_env = scrub_git_env(allow_local=is_local_path)

    if dest.exists() or _is_symlink_or_junction(dest):
        if _is_symlink_or_junction(dest):
            raise ValueError(f"{APP_NAME}: refusing symlink or junction cached dependency: {dest}")
        receipt_p = export_receipt_path(store_dir, rev)
        receipt_origin: str | None = None
        if expected_tree_hash:
            if hash_tree(dest) != expected_tree_hash:
                raise RuntimeError(f"{APP_NAME}: cached tree_hash mismatch for {rev}")
            if receipt_p.is_file() and not _is_symlink_or_junction(receipt_p):
                try:
                    rdata = json.loads(receipt_p.read_text(encoding="utf-8"))
                    if isinstance(rdata, dict):
                        receipt_origin = str(rdata.get("origin", "")) or None
                except (OSError, ValueError):
                    pass
        elif run_fn is None:
            if receipt_p.exists() or _is_symlink_or_junction(receipt_p):
                if _is_symlink_or_junction(receipt_p) or not receipt_p.is_file():
                    raise RuntimeError(f"{APP_NAME}: invalid or symlinked export receipt for {rev}")
                try:
                    rdata = json.loads(receipt_p.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise RuntimeError(f"{APP_NAME}: corrupted export receipt for {rev}: {exc}") from exc
                if not isinstance(rdata, dict) or rdata.get("rev") != rev or not isinstance(rdata.get("tree_hash"), str):
                    raise RuntimeError(f"{APP_NAME}: malformed export receipt for {rev}")
                if hash_tree(dest) != rdata["tree_hash"]:
                    raise RuntimeError(f"{APP_NAME}: cached export tree_hash mismatch (dirty/tampered) for {rev}")
                receipt_origin = str(rdata.get("origin", "")) or None
            elif (dest / ".git").exists():
                # Backward-compatible strict audit for pre-v0.3 cached checkouts containing .git
                git_bin = resolve_system_binary("git")
                proc = subprocess.run(
                    [git_bin, *_GIT_SAFE_OPTS, "-C", str(dest), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    env=git_env,
                    check=False,
                )
                if proc.returncode != 0 or proc.stdout.strip() != rev:
                    raise RuntimeError(f"{APP_NAME}: cached checkout HEAD mismatch for {rev}")
                status_proc = subprocess.run(
                    [git_bin, *_GIT_SAFE_OPTS, "-C", str(dest), "status", "--porcelain"],
                    capture_output=True,
                    text=True,
                    env=git_env,
                    check=False,
                )
                if status_proc.returncode != 0 or status_proc.stdout.strip() != "":
                    raise RuntimeError(f"{APP_NAME}: cached checkout has dirty/tampered working tree for {rev}")
            else:
                raise RuntimeError(f"{APP_NAME}: cached checkout missing export receipt or .git metadata for {rev}")
        if (not is_local_path) or receipt_origin == "remote":
            iso_errs = audit_remote_manifest_isolation(dest)
            if iso_errs:
                raise ValueError(iso_errs[0])
        return dest

    if (not is_local_path) and os.environ.get("SCALES_OFFLINE", "").strip() == "1":
        raise RuntimeError(f"{APP_NAME}: refusing remote git fetch in offline/--frozen mode for {url}@{rev}")

    store_dir.mkdir(parents=True, exist_ok=True)
    bare_dir = Path(tempfile.mkdtemp(prefix=f".bare_{rev}_", dir=store_dir))
    export_tmp = Path(tempfile.mkdtemp(prefix=f".tmp_{rev}_", dir=store_dir))
    git_exe = "git" if run_fn is not None else resolve_system_binary("git")
    runner = run_fn or (
        lambda cmd, cwd=None: subprocess.run(cmd, cwd=cwd, env=git_env, capture_output=True, check=False).returncode
    )
    try:
        init_cmd = [git_exe, *_GIT_SAFE_OPTS, "init", "--bare", "--template=", str(bare_dir)]
        if runner(init_cmd, cwd=None) != 0:
            raise RuntimeError(f"{APP_NAME}: git bare init failed for {url}")

        fetch_prefix = [git_exe, *_GIT_SAFE_OPTS]
        if not is_local_path:
            fetch_prefix.extend(["-c", "protocol.file.allow=never"])
        shallow_fetch_cmd = [
            *fetch_prefix,
            "-C",
            str(bare_dir),
            "fetch",
            "--no-tags",
            "--depth=1",
            "--",
            url,
            rev,
        ]
        rc = runner(shallow_fetch_cmd, cwd=None)
        if rc != 0:
            fallback_fetch_cmd = [
                *fetch_prefix,
                "-C",
                str(bare_dir),
                "fetch",
                "--no-tags",
                "--",
                url,
                "refs/heads/*:refs/remotes/origin/*",
                "refs/tags/*:refs/tags/*",
            ]
            if runner(fallback_fetch_cmd, cwd=None) != 0:
                raise RuntimeError(f"{APP_NAME}: git fetch failed for {url}@{rev}")

        if run_fn is not None:
            # Verify commit and export through injected runner contract when testing command construction
            verify_cmd = [git_exe, *_GIT_SAFE_OPTS, "-C", str(bare_dir), "rev-parse", "--verify", f"{rev}^{{commit}}"]
            if runner(verify_cmd, cwd=None) != 0:
                raise RuntimeError(f"{APP_NAME}: git rev-parse verify failed for {rev}")
            export_cmd = [git_exe, *_GIT_SAFE_OPTS, "-C", str(bare_dir), "ls-tree", "-r", "-z", rev]
            if runner(export_cmd, cwd=None) != 0:
                raise RuntimeError(f"{APP_NAME}: git zero-checkout export failed for {rev}")
        else:
            rev_proc = subprocess.run(
                [git_exe, *_GIT_SAFE_OPTS, "-C", str(bare_dir), "rev-parse", "--verify", f"{rev}^{{commit}}"],
                capture_output=True,
                text=True,
                env=git_env,
                check=False,
            )
            if rev_proc.returncode != 0 or rev_proc.stdout.strip() != rev:
                raise RuntimeError(f"{APP_NAME}: fetched commit verification failed for {rev}")
            _export_blobs_from_bare_repo(git_exe, bare_dir, rev, export_tmp, git_env)

        if not is_local_path:
            iso_errs = audit_remote_manifest_isolation(export_tmp)
            if iso_errs:
                raise ValueError(iso_errs[0])

        actual_hash = hash_tree(export_tmp)
        if expected_tree_hash and actual_hash != expected_tree_hash:
            raise RuntimeError(f"{APP_NAME}: tree_hash mismatch for {rev} ({actual_hash} != {expected_tree_hash})")

        # Publish receipt BEFORE atomic rename so `dest` can never exist without a valid receipt
        _write_export_receipt(
            store_dir,
            rev,
            tree_hash=actual_hash,
            origin=("local" if is_local_path else "remote"),
            url=url,
        )
        try:
            export_tmp.rename(dest)
        except OSError:
            shutil.rmtree(export_tmp, ignore_errors=True)
            if dest.exists() and not _is_symlink_or_junction(dest):
                if hash_tree(dest) == actual_hash:
                    return dest
                raise RuntimeError(f"{APP_NAME}: concurrent cached export hash mismatch for {rev}") from None
            raise
        return dest
    except Exception:
        shutil.rmtree(export_tmp, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(bare_dir, ignore_errors=True)


def scaffold_new_crate(
    name: str,
    root_dir: Path,
    is_bin: bool = False,
    force: bool = False,
    use_rs: bool = False,
) -> Path:
    """Scaffold a guaranteed-proving starter crate with strict LF endings (Scales.toml, src/, specs/, proofs/, SOUNDNESS.md, SKILL.md)."""
    if not SAFE_CRATE_RE.match(name):
        raise ValueError(f"{APP_NAME}: invalid crate name: {name!r}")
    if _is_symlink_or_junction(root_dir):
        raise ValueError(f"{APP_NAME}: refusing to scaffold inside symlink/junction parent: {root_dir}")
    crate_dir = root_dir / name
    if _is_symlink_or_junction(crate_dir):
        raise ValueError(f"{APP_NAME}: refusing to scaffold into symlink or junction: {crate_dir}")
    if crate_dir.exists() and not force and any(crate_dir.iterdir()):
        raise FileExistsError(
            f"{APP_NAME}: target crate directory already exists and is non-empty: {crate_dir} (pass --force to overwrite)"
        )
    for sub in ("src", "specs", "proofs"):
        sub_dir = crate_dir / sub
        if _is_symlink_or_junction(sub_dir):
            raise ValueError(f"{APP_NAME}: refusing to scaffold into symlink or junction subdir: {sub_dir}")
        sub_dir.mkdir(parents=True, exist_ok=True)

    kind = "bin" if is_bin else "lib"
    ext = "rs" if use_rs else "rt"
    entry = f"src/main.{ext}" if is_bin else f"src/lib.{ext}"
    (crate_dir / "Scales.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nkind = "{kind}"\nroot = "{entry}"\n'
        f'target = "x86_64-linux"\n\n[build]\no3 = false\nwhole_program = false\n\n'
        f'[verification]\nproved = true\nrequire_e2e_proof = true\n'
        f'allowed_axioms = []\nallow_unproved = []\npurge_stale_cache = true\n',
        encoding="utf-8",
        newline="\n",
    )
    if use_rs:
        main_fn = "\nfn main() {\n    let _ = add_checked(Pair { a: 1, b: 2 });\n}\n" if is_bin else ""
        src_body = (
            "// Rust-Rattle intersection starter (builds with both cargo and rattle).\n"
            "#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n"
            "pub struct Pair {\n    pub a: u64,\n    pub b: u64,\n}\n\n"
            "pub fn add_checked(p: Pair) -> Option<u64> {\n"
            "    p.a.checked_add(p.b)\n}\n"
            + main_fn
        )
    else:
        main_fn = "\n#[unconfined]\nfn main() -> u8 { 0 }\n" if is_bin else ""
        src_body = (
            '#! [targets("x86_64-linux")]\n\n'
            '#[derive(Copy, Clone, Drop)]\npub struct Pair { pub a: u64, pub b: u64 }\n\n'
            '#[total]\npub fn add_checked(p: Pair) -> u64\n'
            '    requires { p.a + p.b ≤ 18446744073709551615 }\n'
            '    ensures { result ≡ p.a + p.b }\n{\n    p.a + p.b\n}\n'
            + main_fn
        ).replace("#! [", "#![")
    (crate_dir / entry).write_text(src_body, encoding="utf-8", newline="\n")
    (crate_dir / "specs" / "Lib.antt").write_text(
        f"from RattleGenerated.Prelude use ℕ, ◌+◌\nfrom Rattle.{name}.types use Pair\n\n"
        f"abbrev pub pair_sum : Pair → ℕ\npair_sum p = p.a + p.b\n",
        encoding="utf-8",
        newline="\n",
    )
    (crate_dir / "proofs" / "Lib.antt").write_text(
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
        encoding="utf-8",
        newline="\n",
    )
    (crate_dir / "SOUNDNESS.md").write_text(
        f"# Soundness & Verification Scope: `{name}`\n\n"
        "## Gap A: Spec vs. Intent\n"
        f"- Verified with Rattle + AnTT (0 crate axioms). Audit functional specs with `scales audit --spec {entry} --mutate`.\n\n"
        "## Gap B: Model vs. Hardware / OS\n"
        "- Inherits Rattle's x86-64-v3 and Linux syscall model assumptions.\n\n"
        "## Gap C: Prover, Cache & Supply Chain\n"
        "- Always purge stale `.cache` dirs before proved steps, pin `rattle_toolchain_sha256` and `unconfined_fns` in `Scales.lock`, and recheck via `scales prove --strict-core` (`antt-core --kernel both`).\n",
        encoding="utf-8",
        newline="\n",
    )
    (crate_dir / "SKILL.md").write_text(
        f"# {name} (Rattle + Scales Agent Skill)\n"
        '- Target: `#![targets("x86_64-linux")]`; all structs/enums derive `Drop`.\n'
        "- Keep business logic `#[total]` with explicit `u64` overflow `requires`.\n"
        f"- Import crate types in `specs/*.antt` via `from Rattle.{name}.types use ...`.\n"
        "- Never write vacuous `= ⊤` specs or unqualified uppercase patterns (`Some LIMIT`).\n"
        f"- Run `scales prove` (offline, zero axioms), `scales lemmas <symbol>` on stuck goals, and `scales audit --spec {entry} --agent` before committing.\n",
        encoding="utf-8",
        newline="\n",
    )
    return crate_dir
