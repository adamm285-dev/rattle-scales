"""Regression and fail-closed tests for v0.4.0 minimal-TCB proved gates and build scripts."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from runner import attest
from sdcs_ext import cli as audit_cli

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_minimal_static_elf64() -> bytes:
    """Build a minimal synthetic static ELF64 LE x86-64 binary with PT_LOAD (RX) + PT_GNU_STACK (RW)."""
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 176, 176, 0x1000)
    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0x10)
    return bytes(ehdr) + ph_load + ph_stack


def test_v040_zero_unproved_in_build_scripts_and_minimal_ffi_surface() -> None:
    """Verify bootstrap.sh and native/build_native.sh have zero --unproved, strict cache purge, and 1 C FFI symbol."""
    boot = (REPO_ROOT / "bootstrap.sh").read_text(encoding="utf-8")
    nat_build = (REPO_ROOT / "native" / "build_native.sh").read_text(encoding="utf-8")

    assert "--unproved" not in boot, "bootstrap.sh must not build scales_cli --unproved"
    assert "--unproved" not in nat_build, "native/build_native.sh must not link scales-native --unproved"
    assert "verdict -O3 --whole-program" in boot
    assert "verdict -O3 --whole-program" in nat_build
    assert 'scales-native.cache' in nat_build, "native/build_native.sh must purge stale scales-native.cache"
    assert '--axiom "scales_native::scales_spawn_wait"' in nat_build
    assert 'if [ ! -f "$OUT_ABS/scales-native.axioms" ]' in nat_build
    assert not (REPO_ROOT / "native" / "src" / "fs_ops.rt").exists(), "obsolete native/src/fs_ops.rt duplicate should be removed"

    zero_ffi_files = [
        REPO_ROOT / "core" / "src" / "lib.rt",
        REPO_ROOT / "core" / "src" / "main.rt",
        REPO_ROOT / "crates" / "manifest" / "src" / "lib.rt",
        REPO_ROOT / "crates" / "audit" / "src" / "lib.rt",
        REPO_ROOT / "crates" / "fs_ops" / "src" / "lib.rt",
        REPO_ROOT / "crates" / "sha256" / "src" / "lib.rt",
        REPO_ROOT / "crates" / "u128" / "src" / "lib.rt",
        REPO_ROOT / "crates" / "eth_rlp" / "src" / "lib.rt",
    ]
    for path in zero_ffi_files:
        raw = path.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {path} (AnTT rejects U+000D)"
        text = raw.decode("utf-8")
        assert 'extern "C"' not in text, f"Unexpected C FFI in zero-FFI crate {path}"

    native_main = (REPO_ROOT / "native" / "src" / "main.rt").read_bytes()
    assert b"\r" not in native_main
    native_text = native_main.decode("utf-8")
    assert native_text.count('extern "C"') == 1
    assert "safe fn scales_spawn_wait" in native_text

    # Every .antt file across core/, crates/, and native/ must be strictly LF (zero CR)
    for root_dir in (REPO_ROOT / "core", REPO_ROOT / "crates", REPO_ROOT / "native"):
        for antt_file in root_dir.rglob("*.antt"):
            assert b"\r" not in antt_file.read_bytes(), f"CR byte found in {antt_file}"


def test_v040_proved_elf64_and_source_gate_delegation_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify proved gate delegation accepts valid static ELFs, scrubs env, and fails closed on every fault."""
    elf_bytes = _make_minimal_static_elf64()
    elf_file = tmp_path / "sample_elf"
    elf_file.write_bytes(elf_bytes)
    fake_bin = tmp_path / "scales_cli"
    fake_bin.write_bytes(elf_bytes)

    seen_kwargs: list[dict[str, object]] = []

    def fake_run_ok(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen_kwargs.append(dict(kwargs))
        assert kwargs.get("capture_output") is True
        assert kwargs.get("encoding") == "utf-8"
        env_map = kwargs.get("env")
        assert isinstance(env_map, dict)
        assert "LD_PRELOAD" not in env_map and "MALLOC_CONF" not in env_map and "BASH_ENV" not in env_map
        inp = str(kwargs.get("input", ""))
        assert inp.startswith("MODE audit-elf64\nFRAME HEX 1\n")
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="ELF64_AUDIT is_elf64=1 static_clean=1 load_count=1 has_interp=0 dt_needed=0 dynamic_malformed=0 gnu_stack=1 nx_stack=1 wx_segments=0\nOK\n",
            stderr="",
        )

    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("MALLOC_CONF", "prof:true")
    monkeypatch.setenv("BASH_ENV", "/tmp/pwn.sh")
    monkeypatch.setattr(attest, "resolve_proved_core_binary", lambda: fake_bin)
    monkeypatch.setattr(attest.subprocess, "run", fake_run_ok)
    res_ok = attest.audit_elf64_binary(elf_file)
    assert res_ok["static_clean"] is True
    assert res_ok["proved_elf64_gate"] is True
    assert seen_kwargs, "fake_run_ok was never called"

    # Exact max_bytes boundary: equal passes, +1 fails closed (never silent None!)
    res_eq = attest.run_proved_elf64_gate(elf_file, core_bin=fake_bin, max_bytes=len(elf_bytes))
    assert res_eq is not None and res_eq["static_clean"] is True
    res_over = attest.run_proved_elf64_gate(elf_file, core_bin=fake_bin, max_bytes=len(elf_bytes) - 1)
    assert res_over is not None and res_over["static_clean"] is False
    assert "max_bytes" in str(res_over.get("error", ""))

    # Oversized source buffer fails closed (never silent None!)
    over_src = attest.run_proved_source_gate(b"x" * 101, core_bin=fake_bin, max_bytes=100)
    assert over_src == ["PROVED_GATE_SIZE_LIMIT_EXCEEDED"]

    # Non-ELF / shell-script fake_bin is rejected fail-closed!
    script_bin = tmp_path / "spoof.sh"
    script_bin.write_bytes(b"#!/bin/sh\necho 'ELF64_AUDIT is_elf64=1 static_clean=1'\necho OK\n")
    res_spoof = attest.run_proved_elf64_gate(elf_file, core_bin=script_bin)
    assert res_spoof is not None and res_spoof["static_clean"] is False
    assert "static ELF64" in str(res_spoof.get("error", ""))
    assert attest.run_proved_source_gate(b"pub fn f() {}", core_bin=script_bin) == ["PROVED_GATE_INVALID_BINARY"]

    # Disagreement: proved gate rejection MUST fail closed even when Python accepts
    def fake_run_reject(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="ELF64_AUDIT is_elf64=1 static_clean=0 load_count=1 has_interp=1 dt_needed=1 dynamic_malformed=0 gnu_stack=1 nx_stack=1 wx_segments=0\nERR Elf64AuditFailed\n",
            stderr="",
        )

    monkeypatch.setattr(attest.subprocess, "run", fake_run_reject)
    res_rej = attest.audit_elf64_binary(elf_file)
    assert res_rej["static_clean"] is False
    assert res_rej["proved_elf64_gate"] is True
    assert any("proved 0-axiom scales_cli ELF64 gate rejected" in str(e) for e in res_rej["errors"])

    # Malformed output from proved gate fails closed
    def fake_run_bad(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="GARBAGE\n", stderr="")

    monkeypatch.setattr(attest.subprocess, "run", fake_run_bad)
    res_bad = attest.audit_elf64_binary(elf_file)
    assert res_bad["static_clean"] is False
    assert any("malformed output" in str(e) for e in res_bad["errors"])

    # Proved source gate merges additional findings into scan_layer_a AND _read_bounded_audit_file preserves raw \r
    def fake_source_finding(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        inp = str(kwargs.get("input", ""))
        assert inp.startswith("MODE audit-source antt\nFRAME HEX 1\n")
        raw_hex = inp.splitlines()[2]
        assert b"\r" in bytes.fromhex(raw_hex), "raw CR byte must survive _read_bounded_audit_file"
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="FINDING CR_IN_ANTT\nERR SourceAuditFindings\n",
            stderr="",
        )

    monkeypatch.setattr(attest.subprocess, "run", fake_source_finding)
    crlf_antt = tmp_path / "crlf.antt"
    crlf_antt.write_bytes(b"pub ok : Nat\r\nok = 1\r\n")
    read_txt = audit_cli._read_bounded_audit_file(crlf_antt)
    assert "\r" in read_txt
    findings = audit_cli.scan_layer_a(read_txt, filename=str(crlf_antt))
    assert any("CR_IN_ANTT" in f and "0-axiom proved scales_cli" in f for f in findings)


def test_v040_resolve_proved_core_binary_and_elf64_strictness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill platform/file/symlink/return mutants in resolve_proved_core_binary and verify ELF64 edge cases."""
    elf_bytes = _make_minimal_static_elf64()
    valid_bin = tmp_path / "valid_scales_cli"
    valid_bin.write_bytes(elf_bytes)
    non_file_dir = tmp_path / "dir_bin"
    non_file_dir.mkdir()
    script_bin = tmp_path / "spoof_script"
    script_bin.write_bytes(b"#!/bin/sh\necho OK\n")

    # Non-Linux always returns None
    monkeypatch.setattr(attest.sys, "platform", "win32")
    monkeypatch.setenv("SCALES_CORE_BIN", str(valid_bin))
    assert attest.resolve_proved_core_binary() is None

    # Linux resolves valid static ELF64 when executable, rejects dir and shell script fail-closed
    monkeypatch.setattr(attest.sys, "platform", "linux")
    monkeypatch.setattr(attest.os, "access", lambda _p, _m: True)
    assert attest.resolve_proved_core_binary() == valid_bin

    monkeypatch.setenv("SCALES_CORE_BIN", str(non_file_dir))
    assert attest.resolve_proved_core_binary() is None
    res_dir = attest.run_proved_elf64_gate(valid_bin)
    assert res_dir is not None and res_dir["static_clean"] is False

    monkeypatch.setenv("SCALES_CORE_BIN", str(script_bin))
    assert attest.resolve_proved_core_binary() is None
    res_script = attest.run_proved_elf64_gate(valid_bin)
    assert res_script is not None and res_script["static_clean"] is False

    # Symlink target ELF is rejected fail-closed even when core_bin is valid
    monkeypatch.setattr(attest, "_is_symlink_or_junction", lambda p: Path(p) == valid_bin)
    res_sym_target = attest.run_proved_elf64_gate(valid_bin, core_bin=script_bin)
    assert res_sym_target is not None and res_sym_target["static_clean"] is False

    # Restore symlink helper and verify strict ELF64 checks (e_phentsize=64, OOB PT_LOAD, truncated PT_DYNAMIC, DT_AUXILIARY)
    monkeypatch.setattr(attest, "_is_symlink_or_junction", lambda _p: False)
    monkeypatch.delenv("SCALES_CORE_BIN", raising=False)
    monkeypatch.setattr(attest, "resolve_proved_core_binary", lambda: None)

    # e_phentsize = 64 -> rejected
    bad_phent = bytearray(_make_minimal_static_elf64())
    struct.pack_into("<H", bad_phent, 54, 64)
    p_phent = tmp_path / "bad_phent"
    p_phent.write_bytes(bytes(bad_phent) + b"\x00" * 64)
    assert attest.audit_elf64_binary(p_phent)["static_clean"] is False

    # Out-of-bounds PT_LOAD -> rejected
    bad_load = bytearray(_make_minimal_static_elf64())
    struct.pack_into("<Q", bad_load, 64 + 32, 999999)
    p_load = tmp_path / "bad_load"
    p_load.write_bytes(bytes(bad_load))
    assert attest.audit_elf64_binary(p_load)["static_clean"] is False

    # Truncated PT_DYNAMIC (8 bytes) -> rejected
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    total = 64 + 56 * 3 + 8
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0x10)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, 64 + 56 * 3, 0x400000 + 64 + 56 * 3, 0, 8, 8, 8)
    p_dyn8 = tmp_path / "bad_dyn8"
    p_dyn8.write_bytes(bytes(ehdr) + ph_load + ph_stack + ph_dyn + b"\x00" * 8)
    assert attest.audit_elf64_binary(p_dyn8)["static_clean"] is False

    # DT_AUXILIARY (0x7ffffffd) -> rejected
    total_aux = 64 + 56 * 3 + 32
    ph_load_aux = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total_aux, total_aux, 0x1000)
    ph_dyn_aux = struct.pack("<IIQQQQQQ", 2, 6, 64 + 56 * 3, 0x400000 + 64 + 56 * 3, 0, 32, 32, 8)
    dyn_entries = struct.pack("<qQ", 0x7FFFFFFD, 0) + struct.pack("<qQ", 0, 0)
    p_aux = tmp_path / "bad_aux"
    p_aux.write_bytes(bytes(ehdr) + ph_load_aux + ph_stack + ph_dyn_aux + dyn_entries)
    assert attest.audit_elf64_binary(p_aux)["static_clean"] is False

    if sys.platform.startswith("linux"):
        sym = tmp_path / "sym_cli"
        os.symlink(valid_bin, sym)
        res_sym = attest.run_proved_elf64_gate(valid_bin, core_bin=sym)
        assert res_sym is not None and res_sym["static_clean"] is False


def test_v040_read_bounded_audit_file_exact_limit_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill off-by-one boundary mutants on _read_bounded_audit_file (== limit allowed, +1 rejected)."""
    monkeypatch.setattr(audit_cli, "MAX_AUDIT_FILE_BYTES", 16)
    exact_file = tmp_path / "exact.rt"
    exact_file.write_bytes(b"a" * 16)
    assert audit_cli._read_bounded_audit_file(exact_file) == "a" * 16

    over_file = tmp_path / "over.rt"
    over_file.write_bytes(b"a" * 17)
    with pytest.raises(ValueError, match="exceeds 16 bytes"):
        audit_cli._read_bounded_audit_file(over_file)


def test_v040_static_pie_core_binary_validation(tmp_path: Path) -> None:
    """Real Rattle verdict static-pie ELFs carry PT_DYNAMIC with 0 loader tags (accepted), whereas DT_NEEDED is rejected."""
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 62, 1, 0x401000, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    total = 64 + 56 * 3 + 32
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0x10)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, 64 + 56 * 3, 0x400000 + 64 + 56 * 3, 0, 32, 32, 8)

    # Static-PIE with PT_DYNAMIC containing only DT_RELA (7) + DT_NULL (0) -> accepted
    pie_ok = tmp_path / "static_pie_ok"
    pie_ok.write_bytes(bytes(ehdr) + ph_load + ph_stack + ph_dyn + struct.pack("<qQ", 7, 0) + struct.pack("<qQ", 0, 0))
    assert attest._is_static_elf64_binary(pie_ok) is True

    # Dynamic binary with DT_NEEDED (1) -> rejected
    dyn_bad = tmp_path / "dynamic_needed_bad"
    dyn_bad.write_bytes(bytes(ehdr) + ph_load + ph_stack + ph_dyn + struct.pack("<qQ", 1, 0) + struct.pack("<qQ", 0, 0))
    assert attest._is_static_elf64_binary(dyn_bad) is False


def test_v040_core_bin_sha256_pinning_and_extended_invisibles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify optional SCALES_CORE_BIN_SHA256 fail-closed pinning and extended invisible/tag code-point detection."""
    valid_bin = tmp_path / "scales_cli"
    valid_bin.write_bytes(_make_minimal_static_elf64())
    good_sha = attest.compute_file_sha256(valid_bin)

    monkeypatch.setattr(attest.sys, "platform", "linux")
    monkeypatch.setattr(attest.os, "access", lambda _p, _m: True)
    monkeypatch.setenv("SCALES_CORE_BIN", str(valid_bin))

    # Matching SHA-256 pin passes
    monkeypatch.setenv("SCALES_CORE_BIN_SHA256", good_sha)
    assert attest.resolve_proved_core_binary() == valid_bin

    # Wrong SHA-256 pin fails closed
    monkeypatch.setenv("SCALES_CORE_BIN_SHA256", "0" * 64)
    assert attest.resolve_proved_core_binary() is None
    res_bad = attest.run_proved_elf64_gate(valid_bin)
    assert res_bad is not None and res_bad["static_clean"] is False

    # Malformed SHA-256 pin fails closed
    monkeypatch.setenv("SCALES_CORE_BIN_SHA256", "not-a-sha")
    assert attest.resolve_proved_core_binary() is None
    res_mal = attest.run_proved_source_gate(b"pub fn ok() -> u64 { 1 }\n")
    assert res_mal == ["PROVED_GATE_INVALID_BINARY"]

    # Extended invisible / default-ignorable / tag code points flagged by Python Layer A
    monkeypatch.delenv("SCALES_CORE_BIN", raising=False)
    monkeypatch.delenv("SCALES_CORE_BIN_SHA256", raising=False)
    monkeypatch.setattr(attest, "resolve_proved_core_binary", lambda: None)
    for cp in ("\u2060", "\u3164", "\ufe0f", "\u034f", "\u00a0", "\U000e0041"):
        fnds = audit_cli.scan_layer_a(f"pub fn bad{cp}() -> u64 {{ 1 }}\n", filename="bad.rt")
        assert any("LEXER_SECURITY" in f for f in fnds), f"Missed invisible U+{ord(cp):04X}: {fnds}"


def test_v040_final_cold_audit_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify HIGH-3 fail-closed SHA256/default-bin checks and HIGH-4/MEDIUM-8 pure-Python Layer-A parity."""
    elf_file = tmp_path / "target_elf"
    elf_file.write_bytes(_make_minimal_static_elf64())

    # HIGH-3: SCALES_CORE_BIN_SHA256 pinned WITHOUT SCALES_CORE_BIN must fail closed (never silently fall back)
    monkeypatch.setattr(attest.sys, "platform", "linux")
    monkeypatch.delenv("SCALES_CORE_BIN", raising=False)
    monkeypatch.setattr(attest, "_default_proved_core_candidates", lambda: (tmp_path / "missing_a", tmp_path / "missing_b"))

    monkeypatch.setenv("SCALES_CORE_BIN_SHA256", "0" * 64)
    res_unfound = attest.run_proved_elf64_gate(elf_file)
    assert res_unfound is not None and res_unfound["static_clean"] is False
    audit_res = attest.audit_elf64_binary(elf_file)
    assert audit_res["static_clean"] is False
    assert attest.run_proved_source_gate(b"pub fn ok() -> u64 { 1 }\n") == ["PROVED_GATE_INVALID_BINARY"]

    monkeypatch.setenv("SCALES_CORE_BIN_SHA256", "NOT-A-VALID-SHA")
    assert attest.run_proved_source_gate(b"pub fn ok() -> u64 { 1 }\n") == ["PROVED_GATE_INVALID_BINARY"]

    # HIGH-3: Tampered default installed core binary must fail closed even when SCALES_CORE_BIN & SHA256 are unset
    monkeypatch.delenv("SCALES_CORE_BIN_SHA256", raising=False)
    tampered_default = tmp_path / "scales_cli"
    tampered_default.write_bytes(b"#!/bin/sh\necho OK\n")
    monkeypatch.setattr(attest, "_default_proved_core_candidates", lambda: (tampered_default,))
    res_tampered = attest.run_proved_elf64_gate(elf_file)
    assert res_tampered is not None and res_tampered["static_clean"] is False
    assert attest.run_proved_source_gate(b"pub fn ok() -> u64 { 1 }\n") == ["PROVED_GATE_INVALID_BINARY"]

    # Benign control: no default binary and no env vars -> pure-Python path returns None cleanly
    monkeypatch.setattr(attest, "_default_proved_core_candidates", lambda: (tmp_path / "absent_cli",))
    assert attest.run_proved_elf64_gate(elf_file) is None
    assert attest.audit_elf64_binary(elf_file)["static_clean"] is True

    # HIGH-4 & MEDIUM-8: Pure-Python scan_layer_a catches turbofish HashMap, ensures { ¬ ⊥ }, named requires { ⊥ / ¬ ⊤ }
    monkeypatch.setattr(attest, "resolve_proved_core_binary", lambda: None)
    f_turbo = audit_cli.scan_layer_a("pub fn f() { let _ = HashMap::<u64, u64>::new(); }\n", filename="t.rt")
    assert any("HASHMAP_FIXED_SEED" in f for f in f_turbo), f_turbo

    f_notbot = audit_cli.scan_layer_a("pub fn f(x: u64) -> u64 ensures { ¬ ⊥ } { x }\n", filename="t.rt")
    assert any("VACUOUS_SPEC" in f for f in f_notbot), f_notbot

    f_named_req = audit_cli.scan_layer_a("pub fn f(x: u64) -> u64 requires pre { ⊥ } ensures { result ≡ 9 } { 0 }\n", filename="t.rt")
    assert any("VACUOUS_SPEC" in f for f in f_named_req), f_named_req

    f_req_nottop = audit_cli.scan_layer_a("pub fn f(x: u64) -> u64 requires { ¬ ⊤ } { 0 }\n", filename="t.rt")
    assert any("VACUOUS_SPEC" in f for f in f_req_nottop), f_req_nottop

    # Multiline requires with AnTT comment inside is caught by balanced-clause check (kills kind == "requires" mutant)
    f_req_ml = audit_cli.scan_layer_a("pub fn f(x: u64) -> u64 requires pre {\n  ⊥ {- keep -}\n} ensures { result ≡ x } { x }\n", filename="t.rt")
    assert any("requires { ⊥ }" in f for f in f_req_ml), f_req_ml

    # Benign control: real non-vacuous contract + panics_only_if { ⊥ } (meaning never panics!) pass cleanly
    f_clean = audit_cli.scan_layer_a(
        "pub fn add1(x: u64) -> u64 requires pre { x < 10 } panics_only_if { ⊥ } ensures ok { result ≡ x + 1 } { x + 1 }\n",
        filename="ok.rt",
    )
    assert f_clean == [], f_clean




