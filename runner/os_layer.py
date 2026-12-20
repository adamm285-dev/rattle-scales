"""Dumb cross-platform OS glue for Scales (backend detection, cache gc, hardened fetch, scales new)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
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
_GIT_SAFE_OPTS = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")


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


def get_cache_dir() -> Path:
    if env_cache := os.environ.get("SCALES_CACHE_DIR"):
        return Path(env_cache)
    home = Path(os.environ.get("SCALES_HOME", Path.home() / ".scales"))
    return home / "cache"


def ensure_cache_dir(cache_dir: Path | None = None) -> Path:
    target = cache_dir or get_cache_dir()
    target.mkdir(parents=True, exist_ok=True)
    marker = target / CACHE_MARKER
    if not marker.exists():
        marker.write_text("scales-cache\n", encoding="utf-8", newline="\n")
    return target


def cache_gc(cache_dir: Path | None = None) -> int:
    target = cache_dir or get_cache_dir()
    if target.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing cache_gc on symlink: {target}")
    resolved = target.resolve()
    if len(resolved.parts) <= 2:
        raise ValueError(f"{APP_NAME}: refusing cache_gc on shallow/root path: {target}")
    if resolved == Path.home().resolve():
        raise ValueError(f"{APP_NAME}: refusing cache_gc on home directory: {target}")
    if not target.exists():
        return 0
    if not target.is_dir():
        raise ValueError(f"{APP_NAME}: refusing cache_gc on non-directory path: {target}")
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
        if child.is_dir() and not child.is_symlink():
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
    """Pruned os.walk excluding only top-level build/VCS dirs (never skipping nested src/target/build.rs)."""
    root_str = str(root)
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        if dirpath == root_str:
            dirnames[:] = sorted(d for d in dirnames if d not in exclude_top_dirs)
        else:
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            is_link = p.is_symlink()
            if is_link and not include_symlinks:
                continue
            if is_link or p.is_file():
                rel = p.relative_to(root).as_posix()
                entries.append((rel, p))
    entries.sort(key=lambda item: item[0])
    return entries


def hash_tree(root: Path) -> str:
    """Injective, streaming SHA-256 over regular files and symlink entries (length-framed, excluding .git/)."""
    h = hashlib.sha256()
    entries = walk_workspace_files(root, exclude_top_dirs=frozenset({".git"}), include_symlinks=True)
    for rel_str, p in entries:
        rel_bytes = rel_str.encode("utf-8")
        if p.is_symlink():
            link_target = os.readlink(p).encode("utf-8")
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


def fetch_git_rev(
    url: str,
    rev: str,
    store_dir: Path,
    expected_tree_hash: str | None = None,
    allow_local: bool = False,
    run_fn: Callable[..., int] | None = None,
) -> Path:
    """Hardened atomic fetch: https-only, git hooks/fsmonitor disabled on all git calls, sibling tmpdir -> atomic rename."""
    validate_git_url(url, allow_local=allow_local)
    if not is_pinned_sha40(rev):
        raise ValueError(f"{APP_NAME}: floating branch/tag rejected; rev must be 40-char lowercase hex SHA: {rev!r}")
    dest = store_dir / rev
    if dest.exists():
        if expected_tree_hash:
            if hash_tree(dest) != expected_tree_hash:
                raise RuntimeError(f"{APP_NAME}: cached tree_hash mismatch for {rev}")
        elif run_fn is None:
            if not (dest / ".git").exists():
                raise RuntimeError(f"{APP_NAME}: cached checkout missing .git metadata for {rev}")
            proc = subprocess.run(
                ["git", *_GIT_SAFE_OPTS, "-C", str(dest), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or proc.stdout.strip() != rev:
                raise RuntimeError(f"{APP_NAME}: cached checkout HEAD mismatch for {rev}")
            status_proc = subprocess.run(
                ["git", *_GIT_SAFE_OPTS, "-C", str(dest), "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=False,
            )
            if status_proc.returncode != 0 or status_proc.stdout.strip() != "":
                raise RuntimeError(f"{APP_NAME}: cached checkout has dirty/tampered working tree for {rev}")
        return dest

    store_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".tmp_{rev}_", dir=store_dir))
    runner = run_fn or (lambda cmd, cwd=None: subprocess.run(cmd, cwd=cwd, check=False).returncode)
    is_local_path = allow_local and (not url.startswith("https://")) and Path(url).exists()
    try:
        clone_cmd = ["git", *_GIT_SAFE_OPTS]
        if not is_local_path:
            clone_cmd.extend(["-c", "protocol.file.allow=never"])
        clone_cmd.extend(["clone", "--no-checkout", "--", url, str(tmp_dir)])
        if runner(clone_cmd, cwd=None) != 0:
            raise RuntimeError(f"{APP_NAME}: git clone failed for {url}")
        checkout_cmd = ["git", *_GIT_SAFE_OPTS, "checkout", "--detach", rev]
        if runner(checkout_cmd, cwd=tmp_dir) != 0:
            raise RuntimeError(f"{APP_NAME}: git checkout failed for {rev}")
        if expected_tree_hash:
            actual = hash_tree(tmp_dir)
            if actual != expected_tree_hash:
                raise RuntimeError(f"{APP_NAME}: tree_hash mismatch for {rev} ({actual} != {expected_tree_hash})")
        tmp_dir.rename(dest)
        return dest
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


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
    crate_dir = root_dir / name
    if crate_dir.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing to scaffold into symlink: {crate_dir}")
    if crate_dir.exists() and not force and any(crate_dir.iterdir()):
        raise FileExistsError(
            f"{APP_NAME}: target crate directory already exists and is non-empty: {crate_dir} (pass --force to overwrite)"
        )
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "specs").mkdir(parents=True, exist_ok=True)
    (crate_dir / "proofs").mkdir(parents=True, exist_ok=True)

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
