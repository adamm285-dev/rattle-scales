"""Hostile-ZIP safe read-only package archive reader (`buzztail.json`/`.zip` interop with strict bomb/overlap/build-file guards)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import tempfile
import zipfile
from pathlib import Path

from runner.os_layer import (
    APP_NAME,
    HASH_CHUNK_BYTES,
    MAX_EXPORT_FILES,
    MAX_EXPORT_TOTAL_BYTES,
    MAX_TREE_FILE_BYTES,
    SAFE_CRATE_RE,
    _is_symlink_or_junction,
    _write_export_receipt,
    audit_remote_manifest_isolation,
    hash_tree,
    is_pinned_sha40,
    validate_export_rel_path,
    validate_git_url,
)

MAX_ZIP_BOMB_RATIO = 100.0
ZIP_BOMB_MIN_BYTES = 1 * 1024 * 1024
LOCAL_FILE_HEADER_SIG = b"\x50\x4b\x03\x04"

DISALLOWED_DATA_PKG_FILES = frozenset(
    {
        "build",
        "build.bazel",
        "workspace",
        "workspace.bazel",
        "module.bazel",
        "makefile",
        "gnumakefile",
        "cmakelists.txt",
        "build.rs",
    }
)
DISALLOWED_DATA_PKG_SUFFIXES = frozenset({".bzl", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".exe", ".so", ".dll", ".dylib"})


def loads_json_strict_unique_keys(raw_text: str) -> object:
    """Parse JSON while failing closed on any duplicate object key."""

    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"{APP_NAME}: duplicate JSON key rejected: {k!r}")
            obj[k] = v
        return obj

    return json.loads(raw_text, object_pairs_hook=_no_dups)


def parse_buzztail_manifest_strict(raw_json: str) -> dict[str, object]:
    """Read-only strict parser for `buzztail.json` rejecting duplicate keys, invalid names, and local path/file:// escapes."""
    data = loads_json_strict_unique_keys(raw_json)
    if not isinstance(data, dict):
        raise TypeError(f"{APP_NAME}: buzztail.json root must be a JSON object")
    name = data.get("name")
    version = data.get("version")
    if not isinstance(name, str) or not SAFE_CRATE_RE.match(name):
        raise ValueError(f"{APP_NAME}: buzztail.json has invalid package name: {name!r}")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"{APP_NAME}: buzztail.json missing string version")
    raw_deps = data.get("dependencies", {})
    if not isinstance(raw_deps, dict):
        raise TypeError(f"{APP_NAME}: buzztail.json dependencies must be an object")
    deps: dict[str, object] = {}
    for dname, dspec in raw_deps.items():
        if not SAFE_CRATE_RE.match(str(dname)):
            raise ValueError(f"{APP_NAME}: buzztail.json invalid dependency name: {dname!r}")
        if isinstance(dspec, dict):
            if "path" in dspec:
                raise ValueError(f"{APP_NAME}: buzztail.json remote package cannot declare local path dep {dname!r}")
            if "branch" in dspec or "tag" in dspec:
                raise ValueError(
                    f"{APP_NAME}: buzztail.json remote package cannot use floating branch/tag dep {dname!r}"
                )
            has_remote_url = False
            for ukey in ("url", "git"):
                if ukey in dspec:
                    uval = dspec[ukey]
                    if not isinstance(uval, str):
                        raise ValueError(f"{APP_NAME}: buzztail.json non-string {ukey} for {dname!r}")
                    validate_git_url(uval, allow_local=False)
                    has_remote_url = True
            if has_remote_url:
                rev = dspec.get("rev")
                if not isinstance(rev, str) or not is_pinned_sha40(rev):
                    raise ValueError(
                        f"{APP_NAME}: buzztail.json remote git/url dep {dname!r} must pin a 40-char lowercase hex rev"
                    )
        deps[str(dname)] = dspec
    return {"name": name, "version": version.strip(), "dependencies": deps}


def _inspect_local_header_and_span(raw_fh, info: zipfile.ZipInfo) -> tuple[int, int]:
    """Verify ZIP local file header matches central directory (filename + sizes when no data descriptor) and return byte span."""
    raw_fh.seek(info.header_offset)
    hdr = raw_fh.read(30)
    if len(hdr) < 30 or hdr[:4] != LOCAL_FILE_HEADER_SIG:
        raise ValueError(f"{APP_NAME}: invalid ZIP local file header for {info.filename!r}")
    (
        _ver,
        loc_flags,
        loc_method,
        _mtime,
        _mdate,
        loc_crc,
        loc_comp,
        loc_uncomp,
        loc_name_len,
        loc_extra_len,
    ) = struct.unpack("<HHHHHIIIHH", hdr[4:])
    loc_name_bytes = raw_fh.read(loc_name_len)
    if loc_name_bytes != info.filename.encode("utf-8"):
        raise ValueError(f"{APP_NAME}: ZIP local header filename mismatch for {info.filename!r}")
    loc_extra = raw_fh.read(loc_extra_len)
    if len(loc_extra) != loc_extra_len:
        raise ValueError(f"{APP_NAME}: truncated ZIP local header extra field for {info.filename!r}")
    if loc_flags & 0x01:
        raise ValueError(f"{APP_NAME}: encrypted ZIP local header rejected for {info.filename!r}")
    if loc_method != info.compress_type:
        raise ValueError(f"{APP_NAME}: ZIP compression method mismatch for {info.filename!r}")
    if (loc_flags & 0x08) != (info.flag_bits & 0x08):
        raise ValueError(f"{APP_NAME}: ZIP local vs central data-descriptor flag mismatch for {info.filename!r}")
    has_data_desc = bool(loc_flags & 0x08)
    if has_data_desc:
        if loc_crc != 0 or loc_comp != 0 or loc_uncomp != 0:
            raise ValueError(
                f"{APP_NAME}: ZIP local header with data-descriptor bit must have zero CRC/sizes for {info.filename!r}"
            )
    else:
        if loc_crc != info.CRC:
            raise ValueError(f"{APP_NAME}: ZIP local vs central directory CRC mismatch for {info.filename!r}")
        if loc_comp == 0xFFFFFFFF or loc_uncomp == 0xFFFFFFFF:
            # Verify genuine Zip64 extra field (header ID 0x0001) matches central directory 64-bit sizes.
            z64_uncomp = loc_uncomp
            z64_comp = loc_comp
            found_z64 = False
            pos = 0
            while pos + 4 <= len(loc_extra):
                hid, hlen = struct.unpack_from("<HH", loc_extra, pos)
                pos += 4
                if pos + hlen > len(loc_extra):
                    raise ValueError(f"{APP_NAME}: truncated ZIP local extra subblock for {info.filename!r}")
                if hid == 0x0001:
                    sub = loc_extra[pos : pos + hlen]
                    off = 0
                    if loc_uncomp == 0xFFFFFFFF:
                        if off + 8 > len(sub):
                            raise ValueError(f"{APP_NAME}: truncated Zip64 uncompressed size for {info.filename!r}")
                        z64_uncomp = struct.unpack_from("<Q", sub, off)[0]
                        off += 8
                    if loc_comp == 0xFFFFFFFF:
                        if off + 8 > len(sub):
                            raise ValueError(f"{APP_NAME}: truncated Zip64 compressed size for {info.filename!r}")
                        z64_comp = struct.unpack_from("<Q", sub, off)[0]
                        off += 8
                    found_z64 = True
                    break
                pos += hlen
            if not found_z64 or z64_comp != info.compress_size or z64_uncomp != info.file_size:
                raise ValueError(
                    f"{APP_NAME}: fake or mismatched Zip64 local header size sentinel for {info.filename!r}"
                )
        elif loc_comp != info.compress_size or loc_uncomp != info.file_size:
            raise ValueError(f"{APP_NAME}: ZIP local vs central directory size mismatch for {info.filename!r}")
    data_start = info.header_offset + 30 + loc_name_len + loc_extra_len
    data_end = data_start + info.compress_size
    return info.header_offset, data_end


def validate_and_extract_package_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    forbid_build_files: bool = True,
) -> dict[str, object]:
    """Atomically extract a packages-as-data .zip with hostile-ZIP defenses, remote Origin isolation, and remote receipt."""
    if _is_symlink_or_junction(zip_path) or not zip_path.is_file():
        raise ValueError(f"{APP_NAME}: invalid or symlinked package archive: {zip_path}")
    if _is_symlink_or_junction(dest_dir):
        raise ValueError(f"{APP_NAME}: refusing symlink destination directory: {dest_dir}")
    if dest_dir.exists():
        raise FileExistsError(f"{APP_NAME}: refusing to merge/overwrite existing ZIP destination: {dest_dir}")

    spans: list[tuple[int, int, str]] = []
    seen_files_lower: set[str] = set()
    seen_dirs_lower: set[str] = set()
    seen_dir_case: dict[str, str] = {}
    total_uncompressed = 0
    file_entries: list[tuple[zipfile.ZipInfo, list[str]]] = []

    with zipfile.ZipFile(zip_path, "r") as zf, zip_path.open("rb") as raw_fh:
        infos = zf.infolist()
        if len(infos) > MAX_EXPORT_FILES:
            raise ValueError(f"{APP_NAME}: archive exceeds max entry count ({len(infos)} > {MAX_EXPORT_FILES})")

        for info in infos:
            if info.flag_bits & 0x1:
                raise ValueError(f"{APP_NAME}: encrypted ZIP entry rejected: {info.filename!r}")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError(
                    f"{APP_NAME}: unsupported ZIP compression method {info.compress_type} for {info.filename!r}"
                )
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise ValueError(f"{APP_NAME}: symlink entry rejected in package archive: {info.filename!r}")
            start, end = _inspect_local_header_and_span(raw_fh, info)
            spans.append((start, end, info.filename))
            if info.is_dir():
                clean_dir = info.filename.rstrip("/")
                if clean_dir:
                    dparts = validate_export_rel_path(clean_dir)
                    for depth in range(1, len(dparts) + 1):
                        exact_d = "/".join(dparts[:depth])
                        norm_d = exact_d.lower()
                        if norm_d in seen_files_lower:
                            raise ValueError(f"{APP_NAME}: ZIP file/dir collision rejected: {info.filename!r}")
                        prev_d = seen_dir_case.get(norm_d)
                        if prev_d is not None and prev_d != exact_d:
                            raise ValueError(
                                f"{APP_NAME}: case-insensitive directory collision rejected in package archive: {prev_d!r} vs {exact_d!r}"
                            )
                        seen_dir_case[norm_d] = exact_d
                        seen_dirs_lower.add(norm_d)
                continue

            parts = validate_export_rel_path(info.filename)
            leaf_low = parts[-1].lower()
            if forbid_build_files and (
                leaf_low in DISALLOWED_DATA_PKG_FILES
                or any(leaf_low.endswith(sfx) for sfx in DISALLOWED_DATA_PKG_SUFFIXES)
            ):
                raise ValueError(f"{APP_NAME}: disallowed build/script file rejected inside data package: {info.filename!r}")

            norm_f = "/".join(p.lower() for p in parts)
            if norm_f in seen_files_lower or norm_f in seen_dirs_lower:
                raise ValueError(f"{APP_NAME}: case-insensitive collision rejected in package archive: {info.filename!r}")
            for depth in range(1, len(parts)):
                exact_d = "/".join(parts[:depth])
                norm_d = exact_d.lower()
                if norm_d in seen_files_lower:
                    raise ValueError(f"{APP_NAME}: file/directory collision rejected in package archive: {info.filename!r}")
                prev_d = seen_dir_case.get(norm_d)
                if prev_d is not None and prev_d != exact_d:
                    raise ValueError(
                        f"{APP_NAME}: case-insensitive directory collision rejected in package archive: {prev_d!r} vs {exact_d!r}"
                    )
                seen_dir_case[norm_d] = exact_d
                seen_dirs_lower.add(norm_d)
            seen_files_lower.add(norm_f)

            if info.file_size > MAX_TREE_FILE_BYTES:
                raise ValueError(f"{APP_NAME}: archive entry exceeds max size ({info.file_size}): {info.filename!r}")
            if info.file_size >= ZIP_BOMB_MIN_BYTES and info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_ZIP_BOMB_RATIO:
                    raise ValueError(f"{APP_NAME}: suspicious ZIP compression ratio ({ratio:.1f}x) for {info.filename!r}")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_EXPORT_TOTAL_BYTES:
                raise ValueError(f"{APP_NAME}: archive total uncompressed size exceeds {MAX_EXPORT_TOTAL_BYTES} bytes")
            file_entries.append((info, parts))

        # Reject overlapping member spans (ZIP parser-differential / bomb attack)
        spans.sort(key=lambda item: (item[0], item[1]))
        prev_end = -1
        for start, end, fname in spans:
            if start < prev_end:
                raise ValueError(f"{APP_NAME}: overlapping ZIP entries detected near {fname!r}")
            prev_end = max(prev_end, end)

        parent_dir = dest_dir.parent
        if _is_symlink_or_junction(parent_dir):
            raise ValueError(f"{APP_NAME}: refusing symlink parent directory for ZIP destination: {parent_dir}")
        parent_dir.mkdir(parents=True, exist_ok=True)
        tmp_extract = Path(tempfile.mkdtemp(prefix=f".tmp_zip_{dest_dir.name}_", dir=parent_dir))
        manifest_meta: dict[str, object] | None = None
        actual_written_total = 0
        try:
            for info, parts in file_entries:
                cur = tmp_extract
                for seg in parts[:-1]:
                    cur = cur / seg
                    if _is_symlink_or_junction(cur):
                        raise ValueError(f"{APP_NAME}: refusing symlink parent directory during ZIP extract: {cur}")
                    cur.mkdir(exist_ok=True)
                target = cur / parts[-1]
                if _is_symlink_or_junction(target):
                    raise ValueError(f"{APP_NAME}: refusing symlink target during ZIP extract: {target}")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                written_file = 0
                fd = os.open(str(target), flags, 0o644)
                try:
                    with zf.open(info, "r") as member_fh:
                        while chunk := member_fh.read(HASH_CHUNK_BYTES):
                            written_file += len(chunk)
                            actual_written_total += len(chunk)
                            if written_file > MAX_TREE_FILE_BYTES or actual_written_total > MAX_EXPORT_TOTAL_BYTES:
                                raise ValueError(
                                    f"{APP_NAME}: ZIP bomb overflow detected while streaming {info.filename!r}"
                                )
                            view = memoryview(chunk)
                            while view:
                                n = os.write(fd, view)
                                view = view[n:]
                finally:
                    os.close(fd)
                if len(parts) == 1 and parts[0].lower() == "buzztail.json":
                    if written_file > 2 * 1024 * 1024:
                        raise ValueError(f"{APP_NAME}: buzztail.json exceeds 2 MiB limit")
                    manifest_meta = parse_buzztail_manifest_strict(target.read_text(encoding="utf-8"))

            # Enforce remote-to-local Origin isolation on any Scales.toml inside the extracted archive BEFORE publish
            iso_errs = audit_remote_manifest_isolation(tmp_extract)
            if iso_errs:
                raise ValueError(iso_errs[0])

            tree_hash = hash_tree(tmp_extract)
            _write_export_receipt(
                parent_dir,
                dest_dir.name,
                tree_hash=tree_hash,
                origin="remote",
                url=f"zip:{zip_path.name}",
            )
            tmp_extract.rename(dest_dir)
        except Exception:
            shutil.rmtree(tmp_extract, ignore_errors=True)
            raise

    return {
        "extracted_files": len(file_entries),
        "total_bytes": actual_written_total,
        "tree_hash": tree_hash,
        "origin": "remote",
        "buzztail_manifest": manifest_meta,
    }
