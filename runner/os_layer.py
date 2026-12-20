"""Dumb cross-platform OS glue for Scales (backend detection, cache gc, hardened fetch, scales new)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

APP_NAME = "scales"
DEFAULT_WSL_DISTRO = "rattle-ubuntu"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_CRATE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
CACHE_MARKER = ".scales_cache_dir"
SAFE_CACHE_DIR_NAMES = frozenset({"cache", ".scales", "scales-cache"})
HASH_CHUNK_BYTES = 65536
MAX_TREE_FILE_BYTES = 64 * 1024 * 1024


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
        marker.write_text("scales-cache\n", encoding="utf-8")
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
    has_marker = (target / CACHE_MARKER).is_file()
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


def hash_tree(root: Path) -> str:
    """Injective, streaming SHA-256 over regular files and symlink entries (length-framed, excluding .git/)."""
    h = hashlib.sha256()
    entries: list[tuple[str, Path]] = []
    for p in root.rglob("*"):
        rel_path = p.relative_to(root)
        if ".git" in rel_path.parts:
            continue
        if p.is_symlink() or p.is_file():
            entries.append((rel_path.as_posix(), p))
    for rel_str, p in sorted(entries, key=lambda item: item[0]):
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
    """Hardened atomic fetch: https-only, git hooks/fsmonitor disabled, sibling tmpdir -> atomic rename."""
    validate_git_url(url, allow_local=allow_local)
    if not is_pinned_sha40(rev):
        raise ValueError(f"{APP_NAME}: floating branch/tag rejected; rev must be 40-char lowercase hex SHA: {rev!r}")
    dest = store_dir / rev
    if dest.exists():
        if expected_tree_hash:
            if hash_tree(dest) != expected_tree_hash:
                raise RuntimeError(f"{APP_NAME}: cached tree_hash mismatch for {rev}")
        elif run_fn is None and (dest / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(dest), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or proc.stdout.strip() != rev:
                raise RuntimeError(f"{APP_NAME}: cached checkout HEAD mismatch for {rev}")
        return dest

    store_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".tmp_{rev}_", dir=store_dir))
    runner = run_fn or (lambda cmd, cwd=None: subprocess.run(cmd, cwd=cwd, check=False).returncode)
    try:
        clone_cmd = [
            "git",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "clone",
            "--no-checkout",
            "--",
            url,
            str(tmp_dir),
        ]
        if runner(clone_cmd, cwd=None) != 0:
            raise RuntimeError(f"{APP_NAME}: git clone failed for {url}")
        if runner(["git", "checkout", "--detach", rev], cwd=tmp_dir) != 0:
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


def scaffold_new_crate(name: str, root_dir: Path, is_bin: bool = False, force: bool = False) -> Path:
    """Scaffold a guaranteed-proving starter crate with Scales.toml, src/, specs/, proofs/, and SKILL.md."""
    if not SAFE_CRATE_RE.match(name):
        raise ValueError(f"{APP_NAME}: invalid crate name: {name!r}")
    crate_dir = root_dir / name
    if crate_dir.is_symlink():
        raise ValueError(f"{APP_NAME}: refusing to scaffold into symlink: {crate_dir}")
    if crate_dir.exists() and not force:
        if any(crate_dir.iterdir()):
            raise FileExistsError(
                f"{APP_NAME}: target crate directory already exists and is non-empty: {crate_dir} (pass --force to overwrite)"
            )
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "specs").mkdir(parents=True, exist_ok=True)
    (crate_dir / "proofs").mkdir(parents=True, exist_ok=True)

    kind = "bin" if is_bin else "lib"
    entry = "src/main.rt" if is_bin else "src/lib.rt"
    (crate_dir / "Scales.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nkind = "{kind}"\nroot = "{entry}"\n'
        f'target = "x86_64-linux"\n\n[verification]\nproved = true\nrequire_e2e_proof = true\n'
        f'allowed_axioms = []\nallow_unproved = []\npurge_stale_cache = true\n',
        encoding="utf-8",
    )
    main_fn = "\n#[unconfined]\nfn main() -> u8 { 0 }\n" if is_bin else ""
    src_body = (
        '#! [targets("x86_64-linux")]\n\n'
        '#[derive(Copy, Clone, Drop)]\npub struct Pair { pub a: u64, pub b: u64 }\n\n'
        '#[total]\npub fn add_checked(p: Pair) -> u64\n'
        '    requires { p.a + p.b ≤ 18446744073709551615 }\n'
        '    ensures { result ≡ p.a + p.b }\n{\n    p.a + p.b\n}\n'
        + main_fn
    ).replace("#! [", "#![")
    (crate_dir / entry).write_text(src_body, encoding="utf-8")
    (crate_dir / "specs" / "Lib.antt").write_text(
        f"from RattleGenerated.Prelude use ℕ, ◌+◌\nfrom Rattle.{name}.types use Pair\n\n"
        f"abbrev pub pair_sum : Pair → ℕ\npair_sum p = p.a + p.b\n",
        encoding="utf-8",
    )
    (crate_dir / "proofs" / "Lib.antt").write_text(
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
        encoding="utf-8",
    )
    (crate_dir / "SKILL.md").write_text(
        f"# {name} (Rattle + Scales Agent Skill)\n"
        '- Target: `#![targets("x86_64-linux")]`; all structs/enums derive `Drop`.\n'
        "- Keep business logic `#[total]` with explicit `u64` overflow `requires`.\n"
        f"- Import crate types in `specs/*.antt` via `from Rattle.{name}.types use ...`.\n"
        "- Never write vacuous `= ⊤` specs or unqualified uppercase patterns (`Some LIMIT`).\n"
        "- Run `scales prove` (offline, zero axioms) and `scales audit --agent` before committing.\n",
        encoding="utf-8",
    )
    return crate_dir
