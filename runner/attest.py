"""Factored `scales attest` & `scales status --json`: ELF64 linkage audit, antt report/core hashes, TOCTOU check, 5-state verdicts."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

from runner.os_layer import (
    APP_NAME,
    _is_symlink_or_junction,
    _safe_is_file,
    hash_tree,
    walk_workspace_files,
)
from runner.policy import audit_call_site_proof_policy
from runner.revisions import verify_revisions_ledger
from runner.toolchain import build_hermetic_compiler_env, resolve_toolchain_layout
from runner.workspace_intel import (
    _read_bounded_text,
    audit_verdict_axioms_files,
    collect_verdict_axioms_observed,
    compute_file_sha256,
    discover_workspace_crates,
    parse_lockfile_security,
    scan_unconfined_fns,
    verify_lockfile_toolchain,
    verify_lockfile_unconfined,
    verify_verdict_binary_identity,
    verify_workspace_source_security,
)

# ELF64 header & program header constants
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 62
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
PF_W = 0x2
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_AUXILIARY = 0x7FFFFFFD
DT_FILTER = 0x7FFFFFFF
DT_AUDIT = 0x6FFFFEFC
DT_DEPAUDIT = 0x6FFFFEFB
_DYNAMIC_LOADER_TAGS = frozenset({DT_NEEDED, DT_AUXILIARY, DT_FILTER, DT_AUDIT, DT_DEPAUDIT})

CONTENT_HASH_ROW_RE = re.compile(r"^--\s*content hash of\s+.+$")
ANTT_CORE_PASSED_RE = re.compile(r"(?m)^\s*(?:passed|checked:\s*[1-9]\d*\s+items)\b")
ATTESTATION_SCHEMA_VERSION = "scales-attestation/v1"


_MAX_ELF_PHDR_BYTES = 16 * 1024 * 1024
_MAX_ELF_DYN_BYTES = 4 * 1024 * 1024
_MAX_ELF_INTERP_BYTES = 4096
_MAX_ELF_NEEDED_NAME_BYTES = 4096
_MAX_PROVED_GATE_ELF_BYTES = 32 * 1024 * 1024
_MAX_PROVED_GATE_SOURCE_BYTES = 2 * 1024 * 1024
_SCRUB_ENV_EXACT = frozenset(
    {
        "GLIBC_TUNABLES",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "HOSTALIASES",
        "RES_OPTIONS",
        "BASH_ENV",
        "ENV",
        "IFS",
    }
)


def _scrubbed_gate_env() -> dict[str, str]:
    """Build a scrubbed child environment matching native/c/spawn_shim.c env filtering."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("LD_", "MALLOC_")) and k not in _SCRUB_ENV_EXACT
    }


def _inspect_elf64_pure(path: Path) -> dict[str, object]:
    """Single-source pure-Python ELF64 static/NX/W^X linkage inspector (bounded header/table reads, zero SHA-256)."""
    if _is_symlink_or_junction(path):
        return {
            "is_elf64": False,
            "static_clean": False,
            "errors": [f"{APP_NAME}: refusing symlink binary during ELF64 audit: {path}"],
        }
    if not _safe_is_file(path):
        return {
            "is_elf64": False,
            "static_clean": False,
            "errors": [f"{APP_NAME}: ELF binary not found: {path}"],
        }
    try:
        file_size = path.stat().st_size
        errors: list[str] = []
        with path.open("rb") as fh:
            ehdr = fh.read(64)
            if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF":
                return {
                    "size_bytes": file_size,
                    "is_elf64": False,
                    "static_clean": False,
                    "errors": ["not an ELF binary"],
                }
            ei_class = ehdr[4]
            ei_data = ehdr[5]
            if ei_class != 2 or ei_data != 1:
                return {
                    "size_bytes": file_size,
                    "is_elf64": False,
                    "static_clean": False,
                    "errors": [f"unsupported ELF format (class={ei_class}, endian={ei_data}; expected ELF64 LE)"],
                }

            e_type, e_machine = struct.unpack_from("<HH", ehdr, 16)
            e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
            if e_type not in (ET_EXEC, ET_DYN):
                errors.append(f"unexpected ELF e_type={e_type} (expected ET_EXEC=2 or ET_DYN=3)")
            if e_machine != EM_X86_64:
                errors.append(f"unexpected ELF e_machine={e_machine} (expected EM_X86_64=62)")
            ph_table_bytes = e_phentsize * e_phnum
            if (
                e_phnum == 0
                or e_phnum > 4096
                or e_phentsize != 56
                or ph_table_bytes > _MAX_ELF_PHDR_BYTES
                or e_phoff > file_size
                or ph_table_bytes > file_size - e_phoff
            ):
                return {
                    "size_bytes": file_size,
                    "is_elf64": True,
                    "e_type": e_type,
                    "e_machine": e_machine,
                    "static_clean": False,
                    "errors": [*errors, "missing, truncated, or malformed ELF64 program header table"],
                }

            fh.seek(e_phoff)
            ph_buf = fh.read(ph_table_bytes)
            if len(ph_buf) < ph_table_bytes:
                return {
                    "size_bytes": file_size,
                    "is_elf64": True,
                    "e_type": e_type,
                    "e_machine": e_machine,
                    "static_clean": False,
                    "errors": [*errors, "truncated ELF64 program header table read"],
                }

            pt_interp: str | None = None
            dt_needed: list[str] = []
            wx_segments = 0
            gnu_stack_present = False
            nx_stack = True
            load_segments: list[tuple[int, int, int, int]] = []
            dynamic_spans: list[tuple[int, int]] = []

            for i in range(e_phnum):
                off = i * e_phentsize
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
                    "<IIQQQQQQ", ph_buf, off
                )
                if p_type == PT_LOAD:
                    if p_offset > file_size or p_filesz > file_size - p_offset:
                        errors.append(
                            f"out-of-bounds PT_LOAD segment (offset={p_offset}, filesz={p_filesz}, file_size={file_size})"
                        )
                    load_segments.append((p_vaddr, p_offset, p_filesz, p_flags))
                    if (p_flags & PF_W) and (p_flags & PF_X):
                        wx_segments += 1
                elif p_type == PT_INTERP:
                    if p_offset <= file_size and p_filesz <= file_size - p_offset:
                        fh.seek(p_offset)
                        raw_interp = fh.read(min(p_filesz, _MAX_ELF_INTERP_BYTES)).split(b"\x00", 1)[0]
                        pt_interp = raw_interp.decode("utf-8", errors="replace")
                    else:
                        pt_interp = "<truncated>"
                elif p_type == PT_DYNAMIC:
                    dynamic_spans.append((p_offset, p_filesz))
                elif p_type == PT_GNU_STACK:
                    gnu_stack_present = True
                    if (p_flags & PF_X) != 0:
                        nx_stack = False

            if not gnu_stack_present:
                nx_stack = False

            def _vaddr_to_file_offset(vaddr: int) -> int | None:
                for lv, lo, lfsz, _ in load_segments:
                    if lv <= vaddr < lv + lfsz:
                        return lo + (vaddr - lv)
                return None

            for dyn_off, dyn_sz in dynamic_spans:
                if (
                    dyn_sz < 16
                    or (dyn_sz % 16) != 0
                    or dyn_off > file_size
                    or dyn_sz > file_size - dyn_off
                    or dyn_sz > _MAX_ELF_DYN_BYTES
                ):
                    errors.append(
                        f"truncated or oversized PT_DYNAMIC segment (offset={dyn_off}, size={dyn_sz}, file_size={file_size})"
                    )
                    continue
                fh.seek(dyn_off)
                dyn_buf = fh.read(dyn_sz)
                if len(dyn_buf) < dyn_sz:
                    errors.append(
                        f"truncated PT_DYNAMIC read (offset={dyn_off}, size={dyn_sz}, got={len(dyn_buf)})"
                    )
                    continue
                needed_offsets: list[int] = []
                strtab_vaddr: int | None = None
                strtab_sz: int | None = None
                pos = 0
                while pos + 16 <= len(dyn_buf):
                    d_tag, d_val = struct.unpack_from("<qQ", dyn_buf, pos)
                    pos += 16
                    if d_tag == DT_NULL:
                        break
                    if d_tag in _DYNAMIC_LOADER_TAGS:
                        needed_offsets.append(int(d_val))
                    elif d_tag == DT_STRTAB:
                        strtab_vaddr = int(d_val)
                    elif d_tag == DT_STRSZ:
                        strtab_sz = int(d_val)
                str_file_off = _vaddr_to_file_offset(strtab_vaddr) if strtab_vaddr is not None else None
                for n_off in needed_offsets:
                    if str_file_off is not None and str_file_off + n_off < file_size:
                        end_bound = min(file_size, str_file_off + strtab_sz) if strtab_sz else file_size
                        read_len = min(max(0, end_bound - (str_file_off + n_off)), _MAX_ELF_NEEDED_NAME_BYTES)
                        fh.seek(str_file_off + n_off)
                        raw_lib = fh.read(read_len).split(b"\x00", 1)[0]
                        dt_needed.append(raw_lib.decode("utf-8", errors="replace"))
                    else:
                        dt_needed.append(f"<strtab+0x{n_off:x}>")
    except OSError as exc:
        return {
            "is_elf64": False,
            "static_clean": False,
            "errors": [f"{APP_NAME}: failed reading ELF binary {path}: {exc}"],
        }

    if not load_segments:
        errors.append("ELF64 has zero PT_LOAD segments")
    if pt_interp is not None:
        errors.append(f"dynamic loader PT_INTERP present: {pt_interp}")
    if dt_needed:
        errors.append(f"dynamic shared libraries DT_NEEDED present: {dt_needed}")
    if not gnu_stack_present:
        errors.append("missing PT_GNU_STACK segment (stack NX not explicitly enforced)")
    elif not nx_stack:
        errors.append("executable PT_GNU_STACK detected (NX violated)")
    if wx_segments > 0:
        errors.append(f"{wx_segments} writable+executable (W^X violation) PT_LOAD segment(s)")

    return {
        "size_bytes": file_size,
        "is_elf64": True,
        "e_type": e_type,
        "e_machine": e_machine,
        "pt_interp": pt_interp,
        "dt_needed": dt_needed,
        "gnu_stack_present": gnu_stack_present,
        "nx_stack": nx_stack,
        "wx_segments": wx_segments,
        "static_clean": (len(errors) == 0),
        "errors": errors,
    }


def _is_static_elf64_binary(path: Path) -> bool:
    """Bounded pure-Python check ensuring a candidate proved core binary is a real static/static-pie ELF64 LE x86-64."""
    return bool(_inspect_elf64_pure(path).get("static_clean", False))


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _verify_optional_core_sha256(path: Path) -> str | None:
    """If SCALES_CORE_BIN_SHA256 is set, verify the gate binary digest fail-closed."""
    expected = os.environ.get("SCALES_CORE_BIN_SHA256", "").strip()
    if not expected:
        return None
    if not _SHA256_HEX_RE.match(expected):
        return f"invalid SCALES_CORE_BIN_SHA256 digest format (expected 64 hex chars): {expected!r}"
    try:
        actual = compute_file_sha256(path)
    except OSError as exc:
        return f"failed computing SHA-256 for proved gate binary {path}: {exc}"
    if actual.lower() != expected.lower():
        return f"proved gate binary SHA-256 mismatch for {path}: expected {expected.lower()}, got {actual.lower()}"
    return None


def _default_proved_core_candidates() -> tuple[Path, Path]:
    repo_root = Path(__file__).resolve().parent.parent
    return (
        repo_root / "core" / "build" / "scales_cli",
        repo_root / "core" / "build" / "scales-core-linux-x86_64",
    )


def resolve_proved_core_binary() -> Path | None:
    """Locate a verified static/static-pie ELF64 0-axiom proved scales_cli binary on Linux."""
    if not sys.platform.startswith("linux"):
        return None
    env_bin = os.environ.get("SCALES_CORE_BIN", "").strip()
    if env_bin:
        cand = Path(env_bin)
        if _is_static_elf64_binary(cand) and os.access(cand, os.X_OK) and _verify_optional_core_sha256(cand) is None:
            return cand
        return None
    for cand in _default_proved_core_candidates():
        try:
            if _is_static_elf64_binary(cand) and os.access(cand, os.X_OK) and _verify_optional_core_sha256(cand) is None:
                return cand
        except OSError:
            continue
    return None


def _validate_gate_binary(core_bin: Path | None) -> tuple[Path | None, str | None]:
    """Resolve and validate the proved gate binary once. Returns (path, None), (None, None), or (None, error)."""
    if core_bin is not None:
        if not _is_static_elf64_binary(core_bin):
            return None, f"proved gate binary failed static ELF64 / non-symlink validation: {core_bin}"
        sha_err = _verify_optional_core_sha256(core_bin)
        if sha_err is not None:
            return None, sha_err
        return core_bin, None
    resolved = resolve_proved_core_binary()
    if resolved is not None:
        return resolved, None
    if not sys.platform.startswith("linux"):
        return None, None
    env_sha = os.environ.get("SCALES_CORE_BIN_SHA256", "").strip()
    if env_sha and not _SHA256_HEX_RE.match(env_sha):
        return None, f"invalid SCALES_CORE_BIN_SHA256 digest format (expected 64 hex chars): {env_sha!r}"
    env_bin = os.environ.get("SCALES_CORE_BIN", "").strip()
    if env_bin:
        return (
            None,
            f"configured SCALES_CORE_BIN failed static ELF64, non-symlink, executable, or SHA-256 validation: {env_bin}",
        )
    for cand in _default_proved_core_candidates():
        if os.path.lexists(str(cand)):
            if not _is_static_elf64_binary(cand) or not os.access(cand, os.X_OK):
                return None, f"installed proved core binary failed static ELF64, non-symlink, or executable validation: {cand}"
            sha_err = _verify_optional_core_sha256(cand)
            if sha_err is not None:
                return None, sha_err
    if env_sha:
        return None, f"SCALES_CORE_BIN_SHA256 is set ({env_sha.lower()}) but no matching proved core binary was found on Linux"
    return None, None


def _exec_proved_gate(bin_path: Path, wire: str) -> subprocess.CompletedProcess[str]:
    """Execute the validated static/static-pie scales_cli gate binary with a scrubbed environment."""
    return subprocess.run(
        [str(bin_path)],
        input=wire,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_scrubbed_gate_env(),
        check=False,
        timeout=30,
    )


def _parse_kv_line(line: str, prefix: str) -> dict[str, str] | None:
    stripped = line.strip()
    if not stripped.startswith(prefix):
        return None
    out: dict[str, str] = {}
    for tok in stripped[len(prefix) :].strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def run_proved_elf64_gate(
    path: Path,
    core_bin: Path | None = None,
    *,
    max_bytes: int = _MAX_PROVED_GATE_ELF_BYTES,
) -> dict[str, object] | None:
    """Delegate ELF64 static/NX/W^X verification to the 0-axiom proved scales_cli ELF when available."""
    bin_path, bin_err = _validate_gate_binary(core_bin)
    if bin_err is not None:
        return {"available": True, "static_clean": False, "error": bin_err}
    if bin_path is None:
        return None
    if _is_symlink_or_junction(path) or not _safe_is_file(path):
        return {"available": True, "static_clean": False, "error": f"refusing symlink or non-regular ELF target: {path}"}
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        return {"available": True, "static_clean": False, "error": f"failed reading ELF target for proved gate: {exc}"}
    if len(raw) > max_bytes:
        return {
            "available": True,
            "static_clean": False,
            "error": f"ELF64 exceeds proved gate max_bytes limit ({max_bytes} bytes)",
        }

    wire = f"MODE audit-elf64\nFRAME HEX 1\n{raw.hex()}\n"
    try:
        proc = _exec_proved_gate(bin_path, wire)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "static_clean": False, "error": f"proved ELF64 gate failed to execute: {exc}"}

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    parsed = _parse_kv_line(lines[0], "ELF64_AUDIT") if lines else None
    if parsed is None:
        return {
            "available": True,
            "static_clean": False,
            "error": f"proved ELF64 gate returned malformed output (rc={proc.returncode})",
        }
    clean = proc.returncode == 0 and parsed.get("static_clean") == "1" and "OK" in lines
    return {
        "available": True,
        "static_clean": clean,
        "fields": parsed,
        "returncode": proc.returncode,
    }


def run_proved_source_gate(
    raw_bytes: bytes,
    *,
    is_antt: bool = False,
    core_bin: Path | None = None,
    max_bytes: int = _MAX_PROVED_GATE_SOURCE_BYTES,
) -> list[str] | None:
    """Delegate Trojan-Source/homoglyph/Layer-A checks to the 0-axiom proved scales_cli ELF when available."""
    bin_path, bin_err = _validate_gate_binary(core_bin)
    if bin_err is not None:
        return ["PROVED_GATE_INVALID_BINARY"]
    if bin_path is None:
        return None
    if len(raw_bytes) > max_bytes:
        return ["PROVED_GATE_SIZE_LIMIT_EXCEEDED"]

    mode = "audit-source antt" if is_antt else "audit-source"
    wire = f"MODE {mode}\nFRAME HEX 1\n{raw_bytes.hex()}\n"
    try:
        proc = _exec_proved_gate(bin_path, wire)
    except (OSError, subprocess.TimeoutExpired):
        return ["PROVED_GATE_EXEC_ERROR"]

    findings: list[str] = []
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    for ln in lines:
        if ln.startswith("FINDING "):
            findings.append(ln[len("FINDING ") :].strip())
    if proc.returncode == 0 and "OK" in lines and not findings:
        return []
    if findings:
        return findings
    return ["PROVED_GATE_MALFORMED_OUTPUT"]


def audit_elf64_binary(path: Path) -> dict[str, object]:
    """Pure-Python ELF64 static/NX/W^X linkage auditor using streaming SHA-256 and bounded header/table reads."""
    if _is_symlink_or_junction(path):
        return {
            "path": str(path),
            "is_elf64": False,
            "static_clean": False,
            "errors": [f"{APP_NAME}: refusing symlink binary during ELF64 audit: {path}"],
        }
    if not path.is_file():
        return {
            "path": str(path),
            "is_elf64": False,
            "static_clean": False,
            "errors": [f"{APP_NAME}: ELF binary not found: {path}"],
        }
    sha = compute_file_sha256(path)
    inspected = _inspect_elf64_pure(path)
    errors = list(inspected.get("errors", []))
    if not inspected.get("is_elf64", False) or "gnu_stack_present" not in inspected:
        out: dict[str, object] = {
            "path": path.name,
            "sha256": sha,
            "size_bytes": inspected.get("size_bytes", 0),
            "is_elf64": bool(inspected.get("is_elf64", False)),
            "static_clean": False,
            "errors": errors,
        }
        if "e_type" in inspected:
            out["e_type"] = inspected["e_type"]
        if "e_machine" in inspected:
            out["e_machine"] = inspected["e_machine"]
        return out

    proved_gate = run_proved_elf64_gate(path)
    proved_elf64_checked = False
    if proved_gate is not None:
        proved_elf64_checked = True
        if not proved_gate.get("static_clean", False):
            err_msg = str(proved_gate.get("error") or "proved 0-axiom scales_cli ELF64 gate rejected binary")
            if err_msg not in errors:
                errors.append(err_msg)

    return {
        "path": path.name,
        "sha256": sha,
        "size_bytes": inspected["size_bytes"],
        "is_elf64": True,
        "e_type": inspected["e_type"],
        "e_machine": inspected["e_machine"],
        "pt_interp": inspected["pt_interp"],
        "dt_needed": inspected["dt_needed"],
        "gnu_stack_present": inspected["gnu_stack_present"],
        "nx_stack": inspected["nx_stack"],
        "wx_segments": inspected["wx_segments"],
        "proved_elf64_gate": proved_elf64_checked,
        "static_clean": (len(errors) == 0),
        "errors": errors,
    }


def parse_antt_report_json(raw_json: str) -> dict[str, object]:
    """Parse `antt report --json` verifying `trust.clean == True` and `kernel_items_on_trust == 0`."""
    errors: list[str] = []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return {
            "available": True,
            "clean": False,
            "kernel_items_on_trust": None,
            "native_extensions": [],
            "errors": [f"malformed antt report JSON: {exc}"],
        }
    if not isinstance(data, dict):
        return {
            "available": True,
            "clean": False,
            "kernel_items_on_trust": None,
            "native_extensions": [],
            "errors": ["antt report JSON is not an object"],
        }

    trust = data.get("trust")
    trust_clean: bool | None = None
    kernel_on_trust: int | None = None
    native_exts: list[str] = []
    if isinstance(trust, dict):
        if isinstance(trust.get("clean"), bool):
            trust_clean = trust["clean"]
        if isinstance(trust.get("kernel_items_on_trust"), int) and not isinstance(trust.get("kernel_items_on_trust"), bool):
            kernel_on_trust = trust["kernel_items_on_trust"]
    if (
        kernel_on_trust is None
        and isinstance(data.get("kernel_items_on_trust"), int)
        and not isinstance(data.get("kernel_items_on_trust"), bool)
    ):
        kernel_on_trust = int(data["kernel_items_on_trust"])
    raw_exts = data.get("native_extensions")
    if isinstance(raw_exts, list):
        native_exts = [str(x) for x in raw_exts]

    if trust_clean is not True:
        errors.append(f"antt report trust.clean is not true (got {trust_clean!r})")
    if kernel_on_trust is None or kernel_on_trust != 0:
        errors.append(f"antt report kernel_items_on_trust must be 0 (got {kernel_on_trust!r})")
    return {
        "available": True,
        "clean": (len(errors) == 0),
        "trust_clean": trust_clean,
        "kernel_items_on_trust": kernel_on_trust,
        "native_extensions": native_exts,
        "errors": errors,
    }


def aggregate_antt_core_hashes(stdout_text: str) -> dict[str, object]:
    """Aggregate ALL `-- content hash of ` rows from `antt-core --kernel both --hashes` and verify positive pass marker."""
    rows: list[str] = []
    for raw in stdout_text.replace("\r\n", "\n").split("\n"):
        stripped = raw.strip()
        if CONTENT_HASH_ROW_RE.match(stripped):
            rows.append(stripped)
    h = hashlib.sha256()
    for row in sorted(rows):
        rb = row.encode("utf-8")
        h.update(f"H:{len(rb)}:".encode("ascii") + rb + b"\n")
    has_positive_pass = bool(ANTT_CORE_PASSED_RE.search(stdout_text))
    return {
        "row_count": len(rows),
        "rows": rows,
        "combined_sha256": h.hexdigest() if rows else None,
        "positive_pass_marker": has_positive_pass,
    }


def collect_host_containment_facts() -> dict[str, object]:
    """Record honest host containment facts (cpu_v3_ready, fds_0_1_2_open, tracer_pid_zero, rlimit_as, seccomp_mode)."""
    facts: dict[str, object] = {
        "platform": sys.platform,
        "cpu_v3_ready": None,
        "fds_0_1_2_open": None,
        "tracer_pid_zero": None,
        "rlimit_as": None,
        "seccomp_mode": None,
    }
    try:
        for fd in (0, 1, 2):
            os.fstat(fd)
        facts["fds_0_1_2_open"] = True
    except OSError:
        facts["fds_0_1_2_open"] = False

    if sys.platform.startswith("linux"):
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            try:
                txt = cpuinfo.read_text(encoding="utf-8", errors="ignore").lower()
                required = ("avx2", "bmi1", "bmi2", "fma")
                facts["cpu_v3_ready"] = all(re.search(rf"\b{f}\b", txt) for f in required)
            except OSError:
                pass
        proc_status = Path("/proc/self/status")
        if proc_status.is_file():
            try:
                for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("TracerPid:"):
                        facts["tracer_pid_zero"] = line.split(":", 1)[1].strip() == "0"
                    elif line.startswith("Seccomp:"):
                        facts["seccomp_mode"] = int(line.split(":", 1)[1].strip())
            except (OSError, ValueError):
                pass
        if resource is not None:
            try:
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                facts["rlimit_as"] = {"soft": soft, "hard": hard}
            except (AttributeError, OSError):
                pass
    elif sys.platform == "win32":
        try:
            import ctypes

            # PF_AVX2_INSTRUCTIONS_AVAILABLE == 40
            facts["cpu_v3_ready"] = bool(ctypes.windll.kernel32.IsProcessorFeaturePresent(40))
        except (AttributeError, OSError):
            facts["cpu_v3_ready"] = None
    return facts


def hash_workspace_sources(workspace_dir: Path) -> str:
    """Compute a deterministic TOCTOU source hash over manifests, lockfiles, .rt, .rs, and .antt files."""
    h = hashlib.sha256()
    if not workspace_dir.is_dir() or _is_symlink_or_junction(workspace_dir):
        return h.hexdigest()
    for rel, path in walk_workspace_files(workspace_dir):
        if path.name.lower() in ("scales.toml", "scales.lock") or path.suffix.lower() in (".rt", ".rs", ".antt"):
            if _is_symlink_or_junction(path) or not path.is_file():
                continue
            digest = compute_file_sha256(path)
            rec = f"{rel}:{digest}\n".encode()
            h.update(rec)
    return h.hexdigest()


def hash_build_artifacts(workspace_dir: Path) -> str:
    """Compute a deterministic hash over build/ proof caches, verdict binaries, sibling linked binaries, and .axioms artifacts."""
    h = hashlib.sha256()
    build_dir = workspace_dir / "build"
    if not build_dir.is_dir() or _is_symlink_or_junction(build_dir):
        return h.hexdigest()
    for pat in ("*.contracts.cache", "*.theorem.cache", "*.typing.cache"):
        for d in sorted(build_dir.glob(pat)):
            if d.is_dir() and not _is_symlink_or_junction(d):
                h.update(f"D:{d.name}:{hash_tree(d)}\n".encode())
    hashed_files: set[str] = set()
    for pat in ("*.verdict", "*.axioms"):
        for f in sorted(build_dir.glob(pat)):
            if f.is_file() and not _is_symlink_or_junction(f):
                hashed_files.add(f.name)
                h.update(f"F:{f.name}:{compute_file_sha256(f)}\n".encode())
                if pat == "*.verdict":
                    sib = f.with_suffix("")
                    if sib.name not in hashed_files and sib.is_file() and not _is_symlink_or_junction(sib):
                        hashed_files.add(sib.name)
                        h.update(f"B:{sib.name}:{compute_file_sha256(sib)}\n".encode())
    return h.hexdigest()


def _collect_declared_allowed_axioms(workspace_dir: Path, discovered: dict[str, dict[str, object]]) -> set[str]:
    """Read `allowed_axioms` across root and discovered crate Scales.toml manifests."""
    allowed: set[str] = set()
    manifests: list[Path] = []
    root_m = workspace_dir / "Scales.toml"
    if root_m.is_file() and not _is_symlink_or_junction(root_m):
        manifests.append(root_m)
    for info in discovered.values():
        for cand in (info.get("manifest_path"), (info["dir"] / "Scales.toml") if isinstance(info.get("dir"), Path) else None):
            if isinstance(cand, Path) and cand.is_file() and not _is_symlink_or_junction(cand):
                manifests.append(cand)
    seen: set[Path] = set()
    for mp in manifests:
        try:
            key = mp.resolve()
        except OSError:
            key = mp
        if key in seen:
            continue
        seen.add(key)
        try:
            data = tomllib.loads(_read_bounded_text(mp))
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            continue
        for sec_name in ("soundness", "verification", "proofs"):
            sec = data.get(sec_name)
            if isinstance(sec, dict):
                raw_ax = sec.get("allowed_axioms")
                if isinstance(raw_ax, list):
                    for item in raw_ax:
                        if isinstance(item, str) and item.strip():
                            allowed.add(item.strip())
    return allowed


def _newest_source_mtime(workspace_dir: Path) -> float:
    newest = 0.0
    if not workspace_dir.is_dir() or _is_symlink_or_junction(workspace_dir):
        return newest
    for _, path in walk_workspace_files(workspace_dir):
        if path.name.lower() in ("scales.toml", "scales.lock") or path.suffix.lower() in (".rt", ".rs", ".antt"):
            if _is_symlink_or_junction(path) or not path.is_file():
                continue
            try:
                newest = max(newest, path.stat().st_mtime)
            except OSError:
                continue
    return newest


def _cache_dir_oldest_mtime(cache_dir: Path) -> float:
    """Return the OLDEST regular-file mtime in cache_dir (or 0.0 if empty/unreadable so stale/empty caches fail closed)."""
    if not cache_dir.is_dir() or _is_symlink_or_junction(cache_dir):
        return 0.0
    mtimes: list[float] = []
    for _, p in walk_workspace_files(cache_dir, exclude_top_dirs=frozenset()):
        if p.is_file() and not _is_symlink_or_junction(p):
            try:
                mtimes.append(p.stat().st_mtime)
            except OSError:
                continue
    return min(mtimes) if mtimes else 0.0


def _audit_workspace_verdict_binaries(workspace_dir: Path) -> list[dict[str, object]]:
    build_dir = workspace_dir / "build"
    if not build_dir.is_dir() or _is_symlink_or_junction(build_dir):
        return []
    reports: list[dict[str, object]] = []
    seen: set[Path] = set()
    for vp in sorted(build_dir.glob("*.verdict")):
        if vp.is_file() or _is_symlink_or_junction(vp):
            seen.add(vp)
            reports.append(audit_elf64_binary(vp))
            sib = vp.with_suffix("")
            if sib.is_file() and sib not in seen:
                seen.add(sib)
                reports.append(audit_elf64_binary(sib))
    return reports


def build_workspace_attestation(
    workspace_dir: Path,
    *,
    run_antt_core: bool = False,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    antt_report_json: str | None = None,
    antt_core_hashes_stdout: str | None = None,
    actual_rattle_sha256: str | None = None,
    actual_logic_sha256: str | None = None,
    actual_antt_core_sha256: str | None = None,
    post_source_hash_override: str | None = None,
) -> dict[str, object]:
    """Assemble factored attestation (declared / observed / attested) with 5-state non-conflating verdict and TOCTOU check."""
    pre_source_hash = hash_workspace_sources(workspace_dir)
    pre_build_hash = hash_build_artifacts(workspace_dir)
    layout = resolve_toolchain_layout()
    lock_path = workspace_dir / "Scales.lock"
    lock_meta = (
        parse_lockfile_security(lock_path)
        if (lock_path.exists() or _is_symlink_or_junction(lock_path))
        else {
            "rattle_toolchain_sha256": None,
            "checked_logic_sha256": None,
            "antt_core_sha256": None,
            "crates": {},
            "axiom_hashes": {},
            "errors": [],
        }
    )
    discovered = discover_workspace_crates(workspace_dir)
    declared_allowed_axioms = _collect_declared_allowed_axioms(workspace_dir, discovered)

    declared: dict[str, object] = {
        "crates": sorted(discovered.keys()),
        "lockfile_present": lock_path.is_file() and not _is_symlink_or_junction(lock_path),
        "rattle_toolchain_sha256": lock_meta.get("rattle_toolchain_sha256"),
        "checked_logic_sha256": lock_meta.get("checked_logic_sha256"),
        "antt_core_sha256": lock_meta.get("antt_core_sha256"),
        "allowed_axioms": sorted(declared_allowed_axioms),
        "pinned_axiom_hashes": dict(lock_meta.get("axiom_hashes", {})),  # type: ignore[arg-type]
        "toolchain_layout": layout.to_dict(),
    }

    source_sec_errors = verify_workspace_source_security(workspace_dir)
    policy_errors = audit_call_site_proof_policy(workspace_dir)
    revision_errors = verify_revisions_ledger(lock_path, workspace_dir=workspace_dir)
    lock_errors: list[str] = list(lock_meta.get("errors", []))  # type: ignore[arg-type]
    if (
        lock_meta.get("rattle_toolchain_sha256") is not None
        or lock_meta.get("checked_logic_sha256") is not None
        or lock_meta.get("antt_core_sha256") is not None
    ):
        lock_errors.extend(
            verify_lockfile_toolchain(
                workspace_dir,
                actual_rattle_sha256=actual_rattle_sha256,
                actual_logic_sha256=actual_logic_sha256,
                actual_antt_core_sha256=actual_antt_core_sha256,
                lock_meta=lock_meta,
            )
        )
    unconfined_errors = verify_lockfile_unconfined(workspace_dir, lock_meta=lock_meta)
    axiom_errors = audit_verdict_axioms_files(workspace_dir)
    observed_axioms, obs_ax_errs = collect_verdict_axioms_observed(workspace_dir)
    for err in obs_ax_errs:
        if err not in axiom_errors:
            axiom_errors.append(err)
    pinned_ax_map: dict[str, str] = dict(lock_meta.get("axiom_hashes", {}))  # type: ignore[arg-type]
    for ax in observed_axioms:
        ax_name = ax["name"]
        if ax_name not in pinned_ax_map and ax_name not in declared_allowed_axioms:
            axiom_errors.append(
                f"{APP_NAME}: unapproved axiom {ax_name!r} declared in {ax['file']} "
                "(not allowlisted in Scales.toml or pinned in Scales.lock)"
            )
    verdict_id_err = verify_verdict_binary_identity(workspace_dir)

    unconfined_surface: dict[str, list[str]] = {}
    for cname in sorted(discovered):
        cdir = discovered[cname]["dir"]
        croot = str(discovered[cname].get("root", "")) or None
        if isinstance(cdir, Path):
            unconfined_surface[cname] = scan_unconfined_fns(cdir, root_rel=croot)

    elf_reports = _audit_workspace_verdict_binaries(workspace_dir)
    build_dir = workspace_dir / "build"
    cache_dirs: list[str] = []
    if build_dir.is_dir() and not _is_symlink_or_junction(build_dir):
        for pat in ("*.contracts.cache", "*.theorem.cache", "*.typing.cache"):
            for p in sorted(build_dir.glob(pat)):
                if p.is_dir() and not _is_symlink_or_junction(p):
                    cache_dirs.append(p.relative_to(workspace_dir).as_posix())

    # Completeness & freshness check for workspace crate proof caches under `--run-kernel`
    missing_crate_caches: list[str] = []
    stale_crate_caches: list[str] = []
    required_cache_dirs: list[str] = []
    if run_antt_core:
        newest_src = _newest_source_mtime(workspace_dir)
        for cname in sorted(discovered):
            for suf in (".contracts.cache", ".theorem.cache", ".typing.cache"):
                cpath = build_dir / f"{cname}{suf}"
                rel_c = f"build/{cname}{suf}"
                if not cpath.is_dir() or _is_symlink_or_junction(cpath):
                    missing_crate_caches.append(rel_c)
                else:
                    required_cache_dirs.append(rel_c)
                    if newest_src > 0.0 and _cache_dir_oldest_mtime(cpath) + 0.05 < newest_src:
                        stale_crate_caches.append(rel_c)

    observed: dict[str, object] = {
        "pre_source_sha256": pre_source_hash,
        "build_artifacts_sha256": pre_build_hash,
        "cache_dirs": cache_dirs,
        "observed_axioms": observed_axioms,
        "missing_crate_caches": missing_crate_caches,
        "stale_crate_caches": stale_crate_caches,
        "unconfined_surface": unconfined_surface,
        "elf64_audits": elf_reports,
        "host_containment": collect_host_containment_facts(),
        "source_security_errors": source_sec_errors,
        "policy_errors": policy_errors,
        "revision_ledger_errors": revision_errors,
        "lockfile_errors": lock_errors,
        "unconfined_errors": unconfined_errors,
        "verdict_axiom_errors": axiom_errors,
        "verdict_identity_error": verdict_id_err,
    }

    # Attested stratum: supplementary antt report JSON + required antt-core --kernel both --hashes + post-build TOCTOU
    antt_report_res: dict[str, object] = {"available": False, "clean": None, "errors": []}
    if antt_report_json is not None:
        antt_report_res = parse_antt_report_json(antt_report_json)

    antt_core_res: dict[str, object] = {
        "executed": False,
        "exit_code": None,
        "hashes": {"row_count": 0, "rows": [], "combined_sha256": None, "positive_pass_marker": False},
    }
    antt_core_spawn_error: str | None = None
    if antt_core_hashes_stdout is not None:
        antt_core_res = {
            "executed": True,
            "exit_code": 0,
            "hashes": aggregate_antt_core_hashes(antt_core_hashes_stdout),
        }
    elif run_antt_core and discovered and not missing_crate_caches and not stale_crate_caches and required_cache_dirs:
        cmd = [
            layout.antt_core_bin,
            "--kernel",
            "both",
            "--hashes",
            "--allow-native-ext",
            "char,nat,string",
            "--allow-axioms",
            "Prim.Axiom.ac,Prim.Axiom.lem",
        ]
        if layout.checked_logic:
            cmd.append(layout.checked_logic)
        cmd.extend(required_cache_dirs)
        try:
            if cmd_fn is not None:
                proc = cmd_fn(cmd, cwd=workspace_dir, capture=True)
            else:
                proc = subprocess.run(
                    cmd,
                    cwd=workspace_dir,
                    capture_output=True,
                    text=True,
                    env=build_hermetic_compiler_env(),
                    check=False,
                )
            antt_core_res = {
                "executed": True,
                "exit_code": proc.returncode,
                "hashes": aggregate_antt_core_hashes((proc.stdout or "") + "\n" + (proc.stderr or "")),
            }
        except (FileNotFoundError, OSError) as exc:
            antt_core_spawn_error = f"{APP_NAME}: failed to execute antt-core binary {layout.antt_core_bin!r}: {exc}"

    post_source_hash = (
        post_source_hash_override if post_source_hash_override is not None else hash_workspace_sources(workspace_dir)
    )
    post_build_hash = hash_build_artifacts(workspace_dir)
    toctou_clean = (post_source_hash == pre_source_hash) and (post_build_hash == pre_build_hash)

    attested: dict[str, object] = {
        "timestamp_utc": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "post_source_sha256": post_source_hash,
        "post_build_artifacts_sha256": post_build_hash,
        "toctou_clean": toctou_clean,
        "antt_report": antt_report_res,
        "antt_core": antt_core_res,
    }

    # 5-state non-conflating verdict: VERIFIED | CONDITIONAL | FAILED | UNCHECKED | INCONCLUSIVE
    fail_reasons: list[str] = []
    fail_reasons.extend(source_sec_errors)
    fail_reasons.extend(policy_errors)
    fail_reasons.extend(revision_errors)
    fail_reasons.extend(lock_errors)
    fail_reasons.extend(unconfined_errors)
    fail_reasons.extend(axiom_errors)
    if verdict_id_err:
        fail_reasons.append(verdict_id_err)
    if antt_core_spawn_error:
        fail_reasons.append(antt_core_spawn_error)
    if not toctou_clean:
        fail_reasons.append(f"{APP_NAME}: TOCTOU source/artifact drift detected mid-attestation")
    for er in elf_reports:
        if not er.get("static_clean", False):
            fail_reasons.append(f"{APP_NAME}: ELF64 audit failed for {er.get('path')}: {er.get('errors')}")
    if antt_report_res.get("available") and not antt_report_res.get("clean"):
        fail_reasons.extend(str(e) for e in list(antt_report_res.get("errors", [])))  # type: ignore[arg-type]

    core_rc = antt_core_res.get("exit_code")
    if antt_core_res.get("executed") and core_rc == 1:
        fail_reasons.append(f"{APP_NAME}: antt-core --kernel both refused proof caches (exit=1)")
    elif antt_core_res.get("executed") and core_rc not in (0, 3, None):
        fail_reasons.append(f"{APP_NAME}: antt-core --kernel both errored (exit={core_rc})")

    verdict_reasons: list[str] = []
    hashes_info: dict[str, object] = antt_core_res["hashes"]  # type: ignore[assignment]
    if fail_reasons:
        verdict = "FAILED"
        verdict_reasons = fail_reasons
    elif antt_core_res.get("executed") and core_rc == 3:
        verdict = "INCONCLUSIVE"
        verdict_reasons = ["antt-core hit resource/step limit (exit=3)"]
    elif run_antt_core and not discovered:
        verdict = "UNCHECKED"
        verdict_reasons = ["no workspace crates discovered in Scales.toml"]
    elif run_antt_core and missing_crate_caches:
        verdict = "UNCHECKED"
        verdict_reasons = [
            f"incomplete proof caches under build/ (missing: {', '.join(missing_crate_caches)})"
        ]
    elif run_antt_core and stale_crate_caches:
        verdict = "UNCHECKED"
        verdict_reasons = [
            f"stale proof caches older than workspace sources ({', '.join(stale_crate_caches)})"
        ]
    elif not antt_core_res.get("executed"):
        # Never mint VERIFIED from self-supplied --antt-report alone or unchecked caches
        verdict = "UNCHECKED"
        verdict_reasons = ["dual-kernel antt-core verification was not executed for this workspace"]
    elif not cache_dirs and not elf_reports:
        verdict = "UNCHECKED"
        verdict_reasons = ["no proved build caches or verdict ELF artifacts present under build/"]
    elif int(hashes_info["row_count"]) == 0 or not bool(hashes_info["positive_pass_marker"]):  # type: ignore[arg-type]
        verdict = "INCONCLUSIVE"
        verdict_reasons = [
            "antt-core --hashes did not emit both `-- content hash of ` rows and positive pass confirmation (`passed`/`checked:`)"
        ]
    else:
        has_unconfined = any(bool(fns) for fns in unconfined_surface.values())
        has_axioms = bool(observed_axioms or declared["pinned_axiom_hashes"] or declared_allowed_axioms)
        if has_unconfined or has_axioms:
            verdict = "CONDITIONAL"
            if has_unconfined:
                verdict_reasons.append("workspace contains allowlisted #[unconfined] functions or .rs crate roots")
            if has_axioms:
                verdict_reasons.append("workspace relies on explicitly allowlisted or pinned axioms")
        else:
            verdict = "VERIFIED"
            verdict_reasons = ["all static, policy, lockfile, ELF64, TOCTOU, and dual-kernel checks passed with 0 axioms and pure crates"]

    return {
        "schema": ATTESTATION_SCHEMA_VERSION,
        "verdict": verdict,
        "verdict_reasons": verdict_reasons,
        "declared": declared,
        "observed": observed,
        "attested": attested,
    }


def build_workspace_status(
    workspace_dir: Path,
    *,
    run_antt_core: bool = False,
    cmd_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    actual_rattle_sha256: str | None = None,
    actual_logic_sha256: str | None = None,
    actual_antt_core_sha256: str | None = None,
) -> dict[str, object]:
    """Read-only workspace posture snapshot (`scales status --json`); never upgrades verdict from unsigned files."""
    att_file = workspace_dir / "build" / "scales.attestation.json"
    saved_attestation: dict[str, object] | None = None
    if att_file.is_file() and not _is_symlink_or_junction(att_file):
        try:
            loaded = json.loads(_read_bounded_text(att_file))
            if isinstance(loaded, dict):
                saved_attestation = loaded
        except (OSError, ValueError):
            saved_attestation = None

    snap = build_workspace_attestation(
        workspace_dir,
        run_antt_core=run_antt_core,
        cmd_fn=cmd_fn,
        actual_rattle_sha256=actual_rattle_sha256,
        actual_logic_sha256=actual_logic_sha256,
        actual_antt_core_sha256=actual_antt_core_sha256,
    )
    if saved_attestation is not None:
        saved_att_sec = saved_attestation.get("attested")
        saved_post_src = saved_att_sec.get("post_source_sha256") if isinstance(saved_att_sec, dict) else None
        saved_post_bld = saved_att_sec.get("post_build_artifacts_sha256") if isinstance(saved_att_sec, dict) else None
        cur_src = snap["observed"]["pre_source_sha256"]  # type: ignore[index]
        cur_bld = snap["observed"]["build_artifacts_sha256"]  # type: ignore[index]
        fresh = (
            isinstance(saved_post_src, str)
            and saved_post_src == cur_src
            and isinstance(saved_post_bld, str)
            and saved_post_bld == cur_bld
        )
        snap["attested"]["saved_attestation_present"] = True  # type: ignore[index]
        snap["attested"]["saved_attestation_fresh"] = fresh  # type: ignore[index]
        snap["attested"]["saved_verdict"] = saved_attestation.get("verdict")  # type: ignore[index]
    else:
        snap["attested"]["saved_attestation_present"] = False  # type: ignore[index]
        snap["attested"]["saved_attestation_fresh"] = False  # type: ignore[index]
    return snap
