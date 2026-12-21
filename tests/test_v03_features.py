"""Comprehensive v0.3 regression and adversarial tests across Priorities 1-5."""

from __future__ import annotations

import io
import json
import os
import struct
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest


def _init_real_git_repo(repo_dir: Path, files: dict[str, bytes]) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@scales.invalid"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Scales Test"], cwd=repo_dir, check=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


def _build_minimal_elf64(
    *,
    pt_interp: bytes | None = None,
    dt_needed: bytes | None = None,
    exec_stack: bool = False,
    wx_load: bool = False,
) -> bytes:
    """Construct a valid minimal ELF64 little-endian binary for unit-testing audit_elf64_binary."""
    phdrs: list[tuple[int, int, int, int, int, int, int, int]] = []
    # Reserve header (64B) + up to 4 phdrs (4 * 56 = 224B) -> payload starts at offset 0x200
    payload = bytearray(0x200)
    base_vaddr = 0x400000

    # PT_LOAD covering [0, ...)
    load_flags = 5 | (2 if wx_load else 0)  # PF_R|PF_X (+ PF_W if wx_load)
    if pt_interp is not None:
        interp_off = len(payload)
        payload.extend(pt_interp + b"\x00")
        phdrs.append((3, 4, interp_off, base_vaddr + interp_off, base_vaddr + interp_off, len(pt_interp) + 1, len(pt_interp) + 1, 1))

    if dt_needed is not None:
        strtab_off = len(payload)
        strtab = b"\x00" + dt_needed + b"\x00"
        payload.extend(strtab)
        dyn_off = len(payload)
        dyn_entries = (
            struct.pack("<qQ", 5, base_vaddr + strtab_off)  # DT_STRTAB
            + struct.pack("<qQ", 10, len(strtab))  # DT_STRSZ
            + struct.pack("<qQ", 1, 1)  # DT_NEEDED -> offset 1 in strtab
            + struct.pack("<qQ", 0, 0)  # DT_NULL
        )
        payload.extend(dyn_entries)
        phdrs.append((2, 6, dyn_off, base_vaddr + dyn_off, base_vaddr + dyn_off, len(dyn_entries), len(dyn_entries), 8))

    # PT_GNU_STACK
    stack_flags = 6 | (1 if exec_stack else 0)  # PF_R|PF_W (+ PF_X if exec_stack)
    phdrs.append((0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16))

    # Prepend PT_LOAD covering full image
    phdrs.insert(0, (1, load_flags, 0, base_vaddr, base_vaddr, len(payload), len(payload), 0x1000))

    # Write ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        base_vaddr,
        64,  # e_phoff
        0,  # e_shoff
        0,
        64,  # e_ehsize
        56,  # e_phentsize
        len(phdrs),
        0,
        0,
        0,
    )
    payload[0:64] = ehdr
    for idx, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", payload, 64 + idx * 56, *ph)
    return bytes(payload)


def test_v03_p1_zero_checkout_git_export_and_origin_isolation(tmp_path: Path, monkeypatch) -> None:
    """Priority 1: real zero-checkout bare export, receipt tampering, offline block, hostile ls-tree, and Origin isolation."""
    from runner.os_layer import (
        audit_remote_manifest_isolation,
        export_receipt_path,
        fetch_git_rev,
        parse_git_ls_tree_z,
        scrub_git_env,
        validate_export_rel_path,
    )
    from runner.workspace_intel import (
        verify_origin_isolation,
        verify_workspace_source_security,
    )

    # 1. Scrubbed git env strips GIT_*/LD_*/BASH_ENV and locks protocol
    env_remote = scrub_git_env(
        allow_local=False,
        base_env={
            "PATH": "/usr/bin",
            "GIT_SSH_COMMAND": "evil",
            "GIT_EXEC_PATH": "/tmp/evil",
            "LD_PRELOAD": "/tmp/evil.so",
            "BASH_ENV": "/tmp/evil.sh",
        },
    )
    assert "GIT_SSH_COMMAND" not in env_remote
    assert "GIT_EXEC_PATH" not in env_remote
    assert "LD_PRELOAD" not in env_remote
    assert "BASH_ENV" not in env_remote
    assert env_remote["GIT_ALLOW_PROTOCOL"] == "https"
    assert env_remote["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env_remote["GIT_TERMINAL_PROMPT"] == "0"
    assert env_remote["GIT_LFS_SKIP_SMUDGE"] == "1"

    # 2. Path & ls-tree hostile checks
    oid = "b" * 40
    for bad_path in ["../escape.rt", "/abs.rt", "a/b\\c.rt", ".git/config", "src/CON.rt", "src/foo:ads", "src/trail."]:
        with pytest.raises(ValueError):
            validate_export_rel_path(bad_path)
    for bad_tree in [
        f"120000 blob {oid}\tsrc/sym.rt\x00".encode(),
        f"160000 commit {oid}\tsubmod\x00".encode(),
        f"100644 blob {oid}\tsrc/A.rt\x00100644 blob {oid}\tsrc/a.rt\x00".encode(),
        f"100644 blob {oid}\tsrc/foo\x00100644 blob {oid}\tsrc/FOO/bar.rt\x00".encode(),
        f"100644 blob {oid}\tsrc/aux.rt\x00".encode(),
    ]:
        with pytest.raises(ValueError):
            parse_git_ls_tree_z(bad_tree)

    # 3. Real git repo -> zero-checkout blob export produces NO .git dir, writes sibling receipt, detects tampering
    src_repo = tmp_path / "src_repo"
    sha = _init_real_git_repo(
        src_repo,
        {
            "Scales.toml": b'[package]\nname = "demo_dep"\nversion = "0.1.0"\n',
            "src/lib.rt": b"pub fn add1(x: u64) -> u64 { x + 1 }\n",
        },
    )
    store = tmp_path / "store"
    exported = fetch_git_rev(str(src_repo), sha, store, allow_local=True)
    assert (exported / "src" / "lib.rt").is_file()
    assert not (exported / ".git").exists()
    assert export_receipt_path(store, sha).is_file()
    # Second call passes cache verification
    assert fetch_git_rev(str(src_repo), sha, store, allow_local=True) == exported
    # Tampering with exported file is caught on next fetch!
    (exported / "src" / "lib.rt").write_text("pub fn add1(x: u64) -> u64 { 0 }\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="dirty/tampered"):
        fetch_git_rev(str(src_repo), sha, store, allow_local=True)

    # 4. Offline/--frozen refuses uncached remote fetch
    monkeypatch.setenv("SCALES_OFFLINE", "1")
    with pytest.raises(RuntimeError, match="offline/--frozen"):
        fetch_git_rev("https://github.com/example/r.git", "e" * 40, tmp_path / "off_store")
    monkeypatch.delenv("SCALES_OFFLINE", raising=False)

    # 5. Remote-to-local Origin isolation blocks path & file:// & floating rev in vendor/ and local git deps
    ws = tmp_path / "ws_origin"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "lib.rt").write_text("pub fn ok() -> u64 { 1 }\n", encoding="utf-8")
    (ws / "Scales.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n\n'
        '[dependencies]\nbad_git = { git = "http://insecure.example/x.git", rev = "main" }\n',
        encoding="utf-8",
    )
    (ws / "vendor" / "third_party").mkdir(parents=True)
    (ws / "vendor" / "third_party" / "Scales.toml").write_text(
        '[package]\nname = "third_party"\nversion = "0.1.0"\n\n'
        '[dependencies]\nsecret = { path = "../../../etc" }\n',
        encoding="utf-8",
    )
    iso_errs = verify_origin_isolation(ws)
    assert any("local `path" in e for e in iso_errs)
    assert any("disallowed git URL" in e for e in iso_errs)
    assert any("floating/unpinned git rev" in e for e in iso_errs)
    assert audit_remote_manifest_isolation(ws / "vendor" / "third_party")
    assert verify_workspace_source_security(ws)


def test_v03_p2_toolchain_autodetect_hermetic_relpaths_locked_and_parallel(tmp_path: Path) -> None:
    """Priority 2: ~/.rattle & $RATTLE_HOME auto-detection, hermetic env, relative argv, --if-io-tests, --locked/--frozen, RAM-capped parallel DAG."""
    from runner.cli import execute_plan, run_core_and_execute
    from runner.toolchain import (
        build_hermetic_compiler_env,
        check_if_io_tests_output,
        relativize_rattle_argv,
        resolve_toolchain_layout,
    )
    from runner.workspace_intel import verify_locked_workspace

    # 1. Prebuilt ~/.rattle auto-detection and $RATTLE_HOME override
    fake_home = tmp_path / "home"
    dot_rattle_bin = fake_home / ".rattle" / "current" / "bin"
    dot_rattle_bin.mkdir(parents=True)
    (dot_rattle_bin / "rattle").write_bytes(b"ELF")
    (dot_rattle_bin / "antt-core").write_bytes(b"ELF")
    (fake_home / ".rattle" / "current" / "checked-logic").mkdir(parents=True)

    lay1 = resolve_toolchain_layout(env={}, home_dir=fake_home, platform_name="win32")
    assert lay1.rattle_source == "prebuilt_dot_rattle"
    assert lay1.rattle_bin == str(dot_rattle_bin / "rattle")
    assert lay1.antt_core_source == "prebuilt_dot_rattle"
    assert lay1.checked_logic == str(fake_home / ".rattle" / "current" / "checked-logic")

    rhome = tmp_path / "custom_rattle_home"
    (rhome / "bin").mkdir(parents=True)
    (rhome / "bin" / "rattle").write_bytes(b"ELF2")
    lay2 = resolve_toolchain_layout(env={"RATTLE_HOME": str(rhome)}, home_dir=fake_home, platform_name="win32")
    assert lay2.rattle_source == "rattle_home"
    assert lay2.rattle_bin == str(rhome / "bin" / "rattle")

    # 2. Hermetic compiler env scrubs LD_*/RUSTFLAGS/CARGO_* and sets deterministic locale/TZ/GLIBC_TUNABLES
    henv = build_hermetic_compiler_env(
        base_env={"PATH": "/usr/bin", "LD_PRELOAD": "/evil.so", "RUSTFLAGS": "-Cbad", "CARGO_HOME": "/x"}
    )
    assert henv["LANG"] == "C" and henv["LC_ALL"] == "C" and henv["TZ"] == "UTC"
    assert "GLIBC_TUNABLES" in henv
    assert "LD_PRELOAD" not in henv and "RUSTFLAGS" not in henv and "CARGO_HOME" not in henv

    # 3. Relative path rewriting for reproducible binaries
    ws = tmp_path / "ws_repro"
    (ws / "src").mkdir(parents=True)
    (ws / "specs").mkdir(parents=True)
    abs_src = str((ws / "src" / "lib.rt").resolve())
    abs_spec = str((ws / "specs" / "Lib.antt").resolve())
    rel_argv = relativize_rattle_argv(
        ["/opt/rattle", "contracts", "--antt", f"Lib.antt={abs_spec}", "--output=/outside/keep.out", abs_src],
        ws,
    )
    assert rel_argv == ["/opt/rattle", "contracts", "--antt", "Lib.antt=specs/Lib.antt", "--output=/outside/keep.out", "src/lib.rt"]

    # 4. 0-byte --if-io-tests sentinel handling
    (ws / "build").mkdir()
    zero_out = ws / "build" / "io_tests.bin"
    zero_out.write_bytes(b"")
    assert check_if_io_tests_output(["rattle", "build", "--if-io-tests", "a.rti", "--output", "build/io_tests.bin"], ws) == "NO_IO_TESTS"
    zero_out.write_bytes(b"DATA")
    assert check_if_io_tests_output(["rattle", "build", "--if-io-tests", "a.rti", "--output", "build/io_tests.bin"], ws) == "HAS_IO_TESTS"

    # 5. --locked fails closed when Scales.lock is missing or misses a crate
    (ws / "Scales.toml").write_text('[package]\nname = "alpha"\nversion = "0.1.0"\n', encoding="utf-8")
    assert any("requires Scales.lock" in e for e in verify_locked_workspace(ws))
    (ws / "Scales.lock").write_text('[[crate]]\nname = "other"\npath = "."\n', encoding="utf-8")
    assert any("missing from Scales.lock: alpha" in e for e in verify_locked_workspace(ws))
    assert run_core_and_execute("/bin/false", ["check"], workspace_dir=ws, locked=True) == 1

    # 6. RAM-capped parallel DAG executor enforces memory_budget_gb and artifact ordering
    lock = threading.Lock()
    in_flight_gb = 0.0
    peak_gb = 0.0
    order: list[str] = []

    def fake_parallel_exec(cmd: list[str]) -> int:
        nonlocal in_flight_gb, peak_gb
        if cmd[0] in ("test", "rm"):
            return 0
        mem = 12.5 if "theorem" in cmd else 5.0
        cname = cmd[cmd.index("--crate-name") + 1]
        with lock:
            in_flight_gb += mem
            peak_gb = max(peak_gb, in_flight_gb)
            order.append(f"start:{cname}:{cmd[1]}")
        time.sleep(0.03)
        with lock:
            in_flight_gb -= mem
            order.append(f"end:{cname}:{cmd[1]}")
        return 0

    plan = [
        "PURGE_CACHE build/a.theorem.cache",
        "EXEC rattle theorem --crate-name a --output build/a.theorem src/a.rt",
        "PURGE_CACHE build/b.theorem.cache",
        "EXEC rattle theorem --crate-name b --output build/b.theorem src/b.rt",
        "PURGE_CACHE build/app.verdict.cache",
        "EXEC rattle verdict --crate-name app --output build/app build/a.theorem build/b.theorem",
        "OK",
    ]
    transcript: list[dict[str, object]] = []
    # Budget 18 GB forces a and b (12.5 GB each -> 25 GB > 18 GB) NOT to overlap!
    rc = execute_plan(plan, memory_budget_gb=18.0, jobs=2, exec_fn=fake_parallel_exec, transcript_out=transcript, out_stream=io.StringIO())
    assert rc == 0
    assert peak_gb <= 18.0
    # Verdict barrier must run strictly after both a and b end
    assert order.index("start:app:verdict") > order.index("end:a:theorem")
    assert order.index("start:app:verdict") > order.index("end:b:theorem")
    assert len(transcript) == 6  # 3 purges + 3 execs in deterministic plan order


def test_v03_p3_whole_body_mutation_proof_pruning_and_prover_diff(tmp_path: Path) -> None:
    """Priority 3: whole-body degenerate cheats, automatic stale proof pruning, PR table, prover-backed diff & transitive drift."""
    from sdcs_ext.contract_diff import (
        diff_contract_sources,
        scrape_solver_witnesses,
        synthesize_inclusion_wrapper,
    )
    from sdcs_ext.mutate import (
        format_mutation_pr_table,
        generate_mutants,
        generate_whole_body_mutants,
        prune_stale_fn_proof_text,
        run_mutation_audit,
    )

    # 1. Whole-body degenerate cheat generator (int, bool, Option, Vec, &mut [u8], echo param)
    src = (
        "pub fn fee(a: u64, b: u64) -> u64\n"
        "    requires { a + b <= 1000 }\n"
        "    ensures { result >= 0 }\n"
        "{\n"
        "    if a < b { a + b } else { a }\n"
        "}\n"
        "pub fn flag() -> bool { true }\n"
        "pub fn maybe() -> Option<u64> { Some(1) }\n"
        "pub fn items() -> Vec<u64> { vec![1] }\n"
        "pub fn wipe(buf: &mut [u8]) { buf[0] = 1; }\n"
        "fn helper(x: u64) -> u64 { x + 1 }\n"
    )
    wb = generate_whole_body_mutants(src)
    rules = {(m.fn_name, m.rule, m.tier) for m in wb}
    assert ("fee", "whole_body_const_zero", "CRITICAL_CHEAT") in rules
    assert ("fee", "whole_body_const_one", "CRITICAL_CHEAT") in rules
    assert ("fee", "whole_body_echo_a", "CRITICAL_CHEAT") in rules
    assert ("flag", "whole_body_const_false", "CRITICAL_CHEAT") in rules
    assert ("maybe", "whole_body_none", "CRITICAL_CHEAT") in rules
    assert ("items", "whole_body_empty_vec", "CRITICAL_CHEAT") in rules
    assert ("wipe", "whole_body_fill_zero_buf", "CRITICAL_CHEAT") in rules
    assert ("helper", "whole_body_const_zero", "HELPER_MUTATION") in rules

    # Default generate_mutants preserves operator-only list; include_whole_body=True prepends cheats
    op_only = generate_mutants(src)
    assert all(not m.is_whole_body for m in op_only)
    combined = generate_mutants(src, include_whole_body=True)
    assert any(m.is_whole_body for m in combined) and any(not m.is_whole_body for m in combined)

    # 2. Automatic stale old-body proof pruning unmasks a weak spec!
    crate = tmp_path / "weak_crate"
    (crate / "src").mkdir(parents=True)
    (crate / "proofs").mkdir(parents=True)
    (crate / "Scales.toml").write_text('[package]\nname = "weak_crate"\nversion = "0.1.0"\n', encoding="utf-8")
    rt_path = crate / "src" / "lib.rt"
    rt_path.write_text(
        "pub fn calc(x: u64) -> u64\n"
        "    ensures { result >= 0 }\n"
        "{\n"
        "    x + 1\n"
        "}\n",
        encoding="utf-8",
    )
    proof_path = crate / "proofs" / "Lib.antt"
    proof_path.write_text(
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n\n"
        "calc-returns : Goal\n"
        "calc-returns = brittle_old_body_tactic\n",
        encoding="utf-8",
    )
    pruned_txt, n_rm = prune_stale_fn_proof_text(proof_path.read_text(encoding="utf-8"), "calc")
    assert n_rm == 2 and "default_tactic" in pruned_txt and "brittle_old_body_tactic" not in pruned_txt

    # Simulate prover: baseline=0; whole-body const_zero fails with brittle proof (rc=1), SUCCEEDS (rc=0) once pruned!
    calls_seen: list[int] = []

    def fake_pruning_prover(cmd: list[str]) -> int:
        if cmd[0] in ("test", "rm"):
            return 0
        calls_seen.append(1)
        # Call 1 = baseline (0); Call 2 = M001 with brittle proof (1); Call 3 = M001 after pruning (0 -> SURVIVED!)
        if len(calls_seen) == 1:
            return 0
        if len(calls_seen) == 2:
            return 1
        if len(calls_seen) == 3:
            return 0
        return 1

    res = run_mutation_audit(
        rt_path,
        ["rattle", "theorem", "src/lib.rt"],
        "build/weak.theorem.cache",
        exec_fn=fake_pruning_prover,
        workspace_root=crate,
        include_whole_body=True,
        prune_stale_proofs=True,
    )
    assert res[0].status == "SURVIVED"
    assert res[0].pruned_old_proofs is True
    assert res[0].tier == "CRITICAL_CHEAT"
    # Verify PR Markdown formatter tiers & escapes `@`
    pr_md = format_mutation_pr_table(res)
    assert "Critical Public Whole-Body Cheats" in pr_md
    assert "after stale old-body proof pruning" in pr_md
    # Ensure original workspace proof file was never mutated in place
    assert "brittle_old_body_tactic" in proof_path.read_text(encoding="utf-8")

    # 3. Prover-backed contract inclusion + solver witness scraping + transitive spec drift
    old_rt = (
        "#[total]\n"
        "pub fn fee(a: u64) -> u64\n"
        "    requires { a < 100 }\n"
        "    ensures { result == fee_spec a }\n"
        "{ a }\n"
    )
    new_rt_reworded = (
        "#[total]\n"
        "pub fn fee(a: u64) -> u64\n"
        "    requires { a <= 99 }\n"
        "    ensures { result == fee_spec a }\n"
        "{ a }\n"
    )
    new_rt_weak = (
        "#[total]\n"
        "pub fn fee(a: u64) -> u64\n"
        "    requires { a < 100 }\n"
        "    ensures { result >= 0 }\n"
        "{ 0 }\n"
    )

    # Check wrapper synthesis
    from sdcs_ext.contract_diff import extract_function_contracts

    wrap = synthesize_inclusion_wrapper(
        extract_function_contracts(old_rt)["fee"],
        extract_function_contracts(new_rt_reworded)["fee"],
        new_rt_reworded,
    )
    assert "pub fn scales_old_contract_wrapper(a: u64) -> u64" in wrap
    assert "fee(a)" in wrap

    # Prover exit 0 -> REWORDED
    diff_ok = diff_contract_sources(old_rt, new_rt_reworded, prove=True, exec_fn=lambda c, cwd: (0, "ok"))
    assert diff_ok[0].verdict == "REWORDED"

    # Prover exit 1 with known.args.* witness -> VERIFIED_COUNTEREXAMPLE
    solver_out = "error: obligation failed\n  known.args.a = 42\n  counterexample: result = 0\n"
    assert scrape_solver_witnesses(solver_out) == ["known.args.a = 42", "result = 0"]
    diff_bad = diff_contract_sources(old_rt, new_rt_weak, prove=True, exec_fn=lambda c, cwd: (1, solver_out))
    assert diff_bad[0].verdict == "VERIFIED_COUNTEREXAMPLE"
    assert "known.args.a = 42" in diff_bad[0].witnesses

    # Effect escalation (#[total] -> #[unconfined])
    new_rt_unconf = "#[unconfined]\npub fn fee(a: u64) -> u64 { a }\n"
    diff_eff = diff_contract_sources(old_rt, new_rt_unconf, prove=True)
    assert diff_eff[0].verdict == "EFFECT_ESCALATION"

    # Transitive spec meaning drift (identical .rt text, changed specs/Lib.antt helper!)
    old_ws = tmp_path / "old_ws"
    new_ws = tmp_path / "new_ws"
    (old_ws / "specs").mkdir(parents=True)
    (new_ws / "specs").mkdir(parents=True)
    (old_ws / "specs" / "Lib.antt").write_text(
        "abbrev pub fee_spec x = inner_fee x\nabbrev pub inner_fee x = x + 1\n", encoding="utf-8"
    )
    (new_ws / "specs" / "Lib.antt").write_text(
        "abbrev pub fee_spec x = inner_fee x\nabbrev pub inner_fee x = 0\n", encoding="utf-8"
    )
    diff_trans = diff_contract_sources(old_rt, old_rt, old_workspace=old_ws, new_workspace=new_ws)
    assert diff_trans[0].verdict == "TRANSITIVE_SPEC_DRIFT"
    assert diff_trans[0].transitive_drifts[0]["changed_symbol"] == "inner_fee"
    assert diff_trans[0].transitive_drifts[0]["symbol_chain"] == ["fee", "fee_spec", "inner_fee"]


def test_v03_p4_revisions_ledger_attest_elf64_and_env_check(tmp_path: Path) -> None:
    """Priority 4: [[revisions]] hash-chain ledger + tamper detection, ELF64 audit, antt-core deep hashes, TOCTOU, 5-state verdicts, env-check."""
    from runner.attest import (
        aggregate_antt_core_hashes,
        audit_elf64_binary,
        build_workspace_attestation,
        build_workspace_status,
        parse_antt_report_json,
    )
    from runner.env_check import format_env_check_text, run_env_check
    from runner.revisions import (
        append_revision_to_lockfile,
        generate_governance_templates,
        verify_revisions_ledger,
    )

    # 1. Append-only [[revisions]] ledger + hash-chain tamper detection + governance templates
    ws = tmp_path / "rev_ws"
    (ws / "src").mkdir(parents=True)
    (ws / "specs").mkdir(parents=True)
    (ws / "Scales.toml").write_text('[package]\nname = "vault"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws / "src" / "lib.rt").write_text(
        "#[total]\npub fn dep(x: u64) -> u64 requires { x > 0 } ensures { result == x } { x }\n", encoding="utf-8"
    )
    (ws / "specs" / "Lib.antt").write_text("abbrev pub spec_id x = x\n", encoding="utf-8")
    lock_p = ws / "Scales.lock"

    e1 = append_revision_to_lockfile(lock_p, "vault", ws, "initial verified deposit contract")
    assert e1["seq"] == 1 and e1["prior_contract_hash"] == "genesis"
    assert verify_revisions_ledger(lock_p) == []

    # Revise contract and append seq 2
    (ws / "src" / "lib.rt").write_text(
        "#[total]\npub fn dep(x: u64) -> u64 requires { x >= 1 } ensures { result == x } { x }\n", encoding="utf-8"
    )
    receipt = tmp_path / "cold_audit.md"
    receipt.write_text("# Cold audit passed\n", encoding="utf-8")
    e2 = append_revision_to_lockfile(lock_p, "vault", ws, "tighten min deposit", audit_receipt_path=receipt)
    assert e2["seq"] == 2
    assert e2["prior_contract_hash"] == e1["new_contract_hash"]
    assert e2["prev_entry_sha256"] == e1["entry_sha256"]
    assert len(str(e2["audit_receipt_sha256"])) == 64
    assert verify_revisions_ledger(lock_p) == []

    # Tamper with reason in seq 1 -> verify_revisions_ledger MUST fail closed!
    tampered = lock_p.read_text(encoding="utf-8").replace("initial verified deposit contract", "sneaky edit")
    lock_p.write_text(tampered, encoding="utf-8")
    assert any("tamper detected" in err for err in verify_revisions_ledger(lock_p))

    gov = generate_governance_templates("@sec-team")
    assert "/Scales.lock @sec-team" in gov[".github/CODEOWNERS"]
    assert "scales check --locked" in gov[".github/workflows/scales-contract-guard.yml"]

    # 2. Pure-Python ELF64 auditor: static clean vs PT_INTERP vs DT_NEEDED vs exec stack vs W+X
    clean_elf = tmp_path / "clean.verdict"
    clean_elf.write_bytes(_build_minimal_elf64())
    r_clean = audit_elf64_binary(clean_elf)
    assert r_clean["static_clean"] is True and r_clean["pt_interp"] is None and r_clean["dt_needed"] == []

    dyn_elf = tmp_path / "dyn.verdict"
    dyn_elf.write_bytes(_build_minimal_elf64(pt_interp=b"/lib64/ld-linux-x86-64.so.2", dt_needed=b"libc.so.6"))
    r_dyn = audit_elf64_binary(dyn_elf)
    assert r_dyn["static_clean"] is False
    assert r_dyn["pt_interp"] == "/lib64/ld-linux-x86-64.so.2"
    assert r_dyn["dt_needed"] == ["libc.so.6"]

    wx_elf = tmp_path / "wx.verdict"
    wx_elf.write_bytes(_build_minimal_elf64(exec_stack=True, wx_load=True))
    r_wx = audit_elf64_binary(wx_elf)
    assert r_wx["static_clean"] is False and r_wx["nx_stack"] is False and r_wx["wx_segments"] == 1

    # 3. antt report JSON & antt-core --hashes ALL-row aggregator
    rep_ok = parse_antt_report_json(json.dumps({"trust": {"clean": True, "kernel_items_on_trust": 0}, "native_extensions": ["nat"]}))
    assert rep_ok["clean"] is True
    rep_bad = parse_antt_report_json(json.dumps({"trust": {"clean": False, "kernel_items_on_trust": 2}}))
    assert rep_bad["clean"] is False

    h_out = "-- content hash of Core.Lib: 1111aaaa\n-- content hash of Core.Spec: 2222bbbb\nchecked: 200 items\npassed\n"
    agg = aggregate_antt_core_hashes(h_out)
    assert agg["row_count"] == 2 and agg["combined_sha256"] is not None and agg["positive_pass_marker"] is True
    # Changing a dependency hash row MUST change combined_sha256!
    agg2 = aggregate_antt_core_hashes("-- content hash of Core.Lib: 1111aaaa\n-- content hash of Core.Spec: 9999ffff\npassed\n")
    assert agg2["combined_sha256"] != agg["combined_sha256"]

    # 4. Factored scales attest 5-state verdicts + TOCTOU source drift check + scales status
    att_ws = tmp_path / "att_ws"
    (att_ws / "src").mkdir(parents=True)
    (att_ws / "build").mkdir(parents=True)
    (att_ws / "Scales.toml").write_text('[package]\nname = "pure_app"\nversion = "0.1.0"\n', encoding="utf-8")
    (att_ws / "src" / "lib.rt").write_text("#[total]\npub fn f(x: u64) -> u64 { x }\n", encoding="utf-8")
    # UNCHECKED before artifacts/kernel
    assert build_workspace_status(att_ws)["verdict"] == "UNCHECKED"
    # VERIFIED with static clean ELF + clean antt report + antt-core --hashes rows + clean TOCTOU
    (att_ws / "build" / "pure_app.verdict").write_bytes(_build_minimal_elf64())
    att_ok = build_workspace_attestation(
        att_ws,
        antt_report_json=json.dumps({"trust": {"clean": True, "kernel_items_on_trust": 0}}),
        antt_core_hashes_stdout=h_out,
    )
    assert att_ok["verdict"] == "VERIFIED"
    assert att_ok["attested"]["toctou_clean"] is True
    # Save attestation and verify `scales status` records saved freshness WITHOUT blindly upgrading live verdict
    (att_ws / "build" / "scales.attestation.json").write_text(json.dumps(att_ok), encoding="utf-8")
    st_fresh = build_workspace_status(att_ws)
    assert st_fresh["verdict"] == "UNCHECKED"
    assert st_fresh["attested"]["saved_attestation_fresh"] is True
    assert st_fresh["attested"]["saved_verdict"] == "VERIFIED"

    # TOCTOU source drift mid-attestation -> FAILED
    att_toctou = build_workspace_attestation(
        att_ws,
        antt_core_hashes_stdout=h_out,
        post_source_hash_override="f" * 64,
    )
    assert att_toctou["verdict"] == "FAILED"
    assert att_toctou["attested"]["toctou_clean"] is False

    # CONDITIONAL when allowlisted #[unconfined] exists
    (att_ws / "src" / "lib.rt").write_text("#[unconfined]\npub fn io_fn() {}\n", encoding="utf-8")
    att_cond = build_workspace_attestation(att_ws, antt_core_hashes_stdout=h_out)
    assert att_cond["verdict"] == "CONDITIONAL"

    # 5. scales env-check detects CRLF in .antt, Windows reserved names, autocrlf=true, and missing AVX2
    ec_ws = tmp_path / "ec_ws"
    (ec_ws / "specs").mkdir(parents=True)
    (ec_ws / "specs" / "Bad.antt").write_bytes(b"abbrev pub x = 1\r\n")
    rep_ec = run_env_check(
        ec_ws,
        platform_name="linux",
        cpuinfo_text="flags : sse2 avx",  # missing avx2
        is_wsl=True,
        autocrlf_override="true",
    )
    assert rep_ec["passed"] is False
    by_id = {c["id"]: c for c in rep_ec["checks"]}  # type: ignore[index]
    assert by_id["isa_avx2"]["status"] == "FAIL"
    assert by_id["antt_crlf"]["status"] == "FAIL"
    assert by_id["git_autocrlf"]["status"] == "WARN"
    assert "Result: FAIL" in format_env_check_text(rep_ec)


def test_v03_p5_hostile_zip_interop_and_used_functional_policy(tmp_path: Path) -> None:
    """Priority 5: hostile-ZIP guards (duplicate JSON keys, build files, symlinks, case collisions, overlaps) & [policy] used_functional."""
    from runner.archive_ingest import (
        parse_buzztail_manifest_strict,
        validate_and_extract_package_zip,
    )
    from runner.policy import audit_call_site_proof_policy

    # 1. Duplicate JSON keys & local path escape in buzztail.json rejected
    with pytest.raises(ValueError, match="duplicate JSON key"):
        parse_buzztail_manifest_strict('{"name": "a", "name": "b", "version": "1.0.0"}')
    with pytest.raises(ValueError, match="local path"):
        parse_buzztail_manifest_strict('{"name": "pkg", "version": "1.0.0", "dependencies": {"x": {"path": "../secret"}}}')

    # 2. Clean packages-as-data .zip succeeds
    clean_zip = tmp_path / "clean.zip"
    with zipfile.ZipFile(clean_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("buzztail.json", '{"name": "math_pkg", "version": "0.1.0", "dependencies": {}}')
        zf.writestr("src/lib.rt", "pub fn id(x: u64) -> u64 { x }\n")
    out_clean = tmp_path / "extracted_clean"
    summary = validate_and_extract_package_zip(clean_zip, out_clean)
    assert summary["extracted_files"] == 2
    assert summary["buzztail_manifest"]["name"] == "math_pkg"  # type: ignore[index]

    # 3. Hostile ZIPs: build file (BUILD.bazel), symlink entry, case collision, overlapping entries
    z_build = tmp_path / "build_file.zip"
    with zipfile.ZipFile(z_build, "w") as zf:
        zf.writestr("BUILD.bazel", "genrule(...)\n")
    with pytest.raises(ValueError, match="disallowed build/script file"):
        validate_and_extract_package_zip(z_build, tmp_path / "out_build")

    z_sym = tmp_path / "sym.zip"
    with zipfile.ZipFile(z_sym, "w") as zf:
        zi = zipfile.ZipInfo("src/link.rt")
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="symlink entry rejected"):
        validate_and_extract_package_zip(z_sym, tmp_path / "out_sym")

    z_case = tmp_path / "case.zip"
    with zipfile.ZipFile(z_case, "w") as zf:
        zf.writestr("src/Lib.rt", "a")
        zf.writestr("src/lib.rt", "b")
    with pytest.raises(ValueError, match="case-insensitive collision"):
        validate_and_extract_package_zip(z_case, tmp_path / "out_case")

    # 4. Optional [policy] call_site_proof = "used_functional" vs "all"
    pws = tmp_path / "policy_ws"
    (pws / "src").mkdir(parents=True)
    (pws / "dep_math" / "src").mkdir(parents=True)
    (pws / "dep_math" / "Scales.toml").write_text('[package]\nname = "dep_math"\nversion = "0.1.0"\n', encoding="utf-8")
    (pws / "dep_math" / "src" / "lib.rt").write_text(
        "#[total]\npub fn proved_add(x: u64) -> u64 ensures { result == x + 1 } { x + 1 }\n"
        "pub fn unused_unproved(x: u64) -> u64 { x }\n"
        "pub fn vacuous_fn(x: u64) -> u64 ensures { ⊤ } { x }\n",
        encoding="utf-8",
    )
    (pws / "Scales.toml").write_text(
        '[package]\nname = "caller"\nversion = "0.1.0"\n\n'
        '[dependencies]\ndep_math = { path = "dep_math" }\n\n'
        '[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    # Calling ONLY proved_add passes under used_functional even though unused_unproved has no ensures!
    (pws / "src" / "lib.rt").write_text("pub fn run(x: u64) -> u64 { dep_math::proved_add(x) }\n", encoding="utf-8")
    assert audit_call_site_proof_policy(pws) == []

    # Calling vacuous_fn fails closed under used_functional!
    (pws / "src" / "lib.rt").write_text(
        "use dep_math::vacuous_fn as vf;\npub fn run(x: u64) -> u64 { vf(x) }\n", encoding="utf-8"
    )
    pol_errs = audit_call_site_proof_policy(pws)
    assert any("dep_math::vacuous_fn" in e for e in pol_errs)

    # Switching to call_site_proof = "all" flags unused_unproved even when not called!
    (pws / "src" / "lib.rt").write_text("pub fn run(x: u64) -> u64 { dep_math::proved_add(x) }\n", encoding="utf-8")
    (pws / "Scales.toml").write_text(
        '[package]\nname = "caller"\nversion = "0.1.0"\n\n'
        '[dependencies]\ndep_math = { path = "dep_math" }\n\n'
        '[policy]\ncall_site_proof = "all"\n',
        encoding="utf-8",
    )
    all_errs = audit_call_site_proof_policy(pws)
    assert any("dep_math::unused_unproved" in e for e in all_errs)


def test_v03_wave1_track_a_regressions(tmp_path: Path, monkeypatch) -> None:
    """Permanent regressions for Wave 1 Track A (F1-F8): parallel DAG order, ZIP origin+atomicity+Zip64, floating git/--locked, dir case collisions, toolchain sort/coherence."""
    from runner.archive_ingest import validate_and_extract_package_zip
    from runner.cli import execute_plan
    from runner.cli import main as cli_main
    from runner.os_layer import (
        fetch_git_rev,
        parse_git_ls_tree_z,
        scrub_git_env,
    )
    from runner.toolchain import resolve_toolchain_layout
    from runner.workspace_intel import (
        classify_crate_origin,
        verify_locked_workspace,
        verify_origin_isolation,
    )

    # F1: --jobs N MUST respect cross-crate topological dependency order even when argv doesn't name dep artifacts
    ws_dag = tmp_path / "ws_dag"
    (ws_dag / "src").mkdir(parents=True)
    (ws_dag / "dep_lib" / "src").mkdir(parents=True)
    (ws_dag / "dep_lib" / "Scales.toml").write_text('[package]\nname = "dep_lib"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws_dag / "Scales.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\ndep_lib = { path = "dep_lib" }\n',
        encoding="utf-8",
    )
    events: list[str] = []
    ev_lock = threading.Lock()

    def trace_exec(cmd: list[str]) -> int:
        if cmd[0] in ("test", "rm"):
            return 0
        cname = cmd[cmd.index("--crate-name") + 1]
        with ev_lock:
            events.append(f"start:{cname}:{cmd[1]}")
        time.sleep(0.02)
        with ev_lock:
            events.append(f"end:{cname}:{cmd[1]}")
        return 0

    dag_plan = [
        "PURGE_CACHE build/dep_lib.contracts.cache",
        "EXEC rattle contracts --crate-name dep_lib --output build/dep_lib.contracts dep_lib/src/lib.rt",
        "PURGE_CACHE build/dep_lib.theorem.cache",
        "EXEC rattle theorem --crate-name dep_lib --output build/dep_lib.theorem dep_lib/src/lib.rt",
        "PURGE_CACHE build/app.contracts.cache",
        "EXEC rattle contracts --crate-name app --output build/app.contracts src/lib.rt",
        "OK",
    ]
    assert execute_plan(dag_plan, jobs=4, cwd=ws_dag, exec_fn=trace_exec, out_stream=io.StringIO()) == 0
    assert events.index("start:app:contracts") > events.index("end:dep_lib:theorem")

    # F2 + F7: import-zip rejects Scales.toml local path escape inside ZIP, leaves zero partial files, and marks clean extract as remote
    bad_zip = tmp_path / "evil_origin.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("buzztail.json", '{"name": "pkg", "version": "1.0.0", "dependencies": {}}')
        zf.writestr("Scales.toml", '[package]\nname = "pkg"\nversion = "1.0.0"\n[dependencies]\ns = { path = "../../../etc" }\n')
    bad_dest = tmp_path / "third_party" / "pkg"
    with pytest.raises(ValueError, match="Origin isolation"):
        validate_and_extract_package_zip(bad_zip, bad_dest)
    assert not bad_dest.exists()

    ok_zip = tmp_path / "good_zip64.zip"
    with zipfile.ZipFile(ok_zip, "w") as zf:
        zf.writestr("buzztail.json", '{"name": "pkg2", "version": "1.0.0", "dependencies": {}}')
        zf.writestr("src/lib.rt", "pub fn x() -> u64 { 1 }\n")
    ok_dest = tmp_path / "ws_zip" / "third_party" / "pkg2"
    res_z = validate_and_extract_package_zip(ok_zip, ok_dest)
    assert res_z["origin"] == "remote"
    assert classify_crate_origin(tmp_path / "ws_zip", ok_dest) == "remote"
    # Existing destination refuses merge
    with pytest.raises(FileExistsError):
        validate_and_extract_package_zip(ok_zip, ok_dest)

    # F3: Receipt write failure before rename does NOT leave poisoned dest without receipt
    src_repo = tmp_path / "atomic_repo"
    sha = _init_real_git_repo(src_repo, {"src/lib.rt": b"pub fn a() -> u64 { 1 }\n"})
    store_f3 = tmp_path / "store_f3"
    import runner.os_layer as ros

    def fail_receipt(*_a, **_kw):
        raise OSError("simulated disk full on receipt")

    monkeypatch.setattr(ros, "_write_export_receipt", fail_receipt)
    with pytest.raises(OSError, match="simulated disk full"):
        fetch_git_rev(str(src_repo), sha, store_f3, allow_local=True)
    assert not (store_f3 / sha).exists()
    monkeypatch.undo()
    assert fetch_git_rev(str(src_repo), sha, store_f3, allow_local=True).is_dir()

    # F4: Floating git deps (missing rev / branch / tag) rejected by Origin isolation AND --locked requires rev+tree_hash; fetch --frozen works
    ws_float = tmp_path / "ws_float"
    (ws_float / "src").mkdir(parents=True)
    (ws_float / "src" / "lib.rt").write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
    (ws_float / "Scales.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n\n'
        '[dependencies]\n'
        'no_rev = { git = "https://github.com/example/a.git" }\n'
        'br_dep = { git = "https://github.com/example/b.git", branch = "main" }\n'
        'tag_dep = { git = "https://github.com/example/c.git", tag = "v1.0" }\n',
        encoding="utf-8",
    )
    (ws_float / "Scales.lock").write_text('[[crate]]\nname = "app"\npath = "."\n', encoding="utf-8")
    iso_f4 = verify_origin_isolation(ws_float)
    assert len([e for e in iso_f4 if "floating" in e or "unpinned" in e]) >= 3
    lock_f4 = verify_locked_workspace(ws_float)
    assert any("no_rev" in e and "missing from Scales.lock" in e for e in lock_f4)
    assert cli_main(["fetch", "https://github.com/example/x.git", "a" * 40, "--frozen"]) == 1

    # F5: Case-variant directory names (A/x + a/y) rejected in ls-tree and ZIP
    oid = "c" * 40
    with pytest.raises(ValueError, match="case-insensitive directory collision"):
        parse_git_ls_tree_z(f"100644 blob {oid}\tA/x.rt\x00100644 blob {oid}\ta/y.rt\x00".encode())
    z_dircase = tmp_path / "dircase.zip"
    with zipfile.ZipFile(z_dircase, "w") as zf:
        zf.writestr("Dir/x.rt", "1")
        zf.writestr("dir/y.rt", "2")
    with pytest.raises(ValueError, match="case-insensitive directory collision"):
        validate_and_extract_package_zip(z_dircase, tmp_path / "out_dircase")

    # F6 + F8c: Natural version sort (0.10.0 > 0.9.0), single-root coherence, swl-rattle layout, DYLD_* scrubbing
    tc_home = tmp_path / "tc_home"
    for ver in ("0.9.0", "0.10.0"):
        (tc_home / ".rattle" / "toolchains" / ver / "bin").mkdir(parents=True)
        (tc_home / ".rattle" / "toolchains" / ver / "bin" / "rattle").write_bytes(b"ELF")
        (tc_home / ".rattle" / "toolchains" / ver / "bin" / "antt-core").write_bytes(b"ELF")
    lay_v = resolve_toolchain_layout(env={}, home_dir=tc_home, platform_name="win32")
    assert "0.10.0" in lay_v.rattle_bin
    # RATTLE_HOME with only rattle does NOT silently steal antt-core from ~/.rattle
    rhome_only = tmp_path / "rhome_only"
    (rhome_only / "rattle" / "build").mkdir(parents=True)
    (rhome_only / "rattle" / "build" / "rattle").write_bytes(b"ELF")
    lay_coh = resolve_toolchain_layout(env={"RATTLE_HOME": str(rhome_only)}, home_dir=tc_home, platform_name="win32")
    assert lay_coh.rattle_source == "rattle_home"
    assert lay_coh.antt_core_source != "prebuilt_dot_rattle"
    # macOS DYLD_INSERT_LIBRARIES scrubbed
    assert "DYLD_INSERT_LIBRARIES" not in scrub_git_env(base_env={"PATH": "/usr/bin", "DYLD_INSERT_LIBRARIES": "/evil.dylib"})


def test_v03_wave1_track_b_regressions(tmp_path: Path) -> None:
    """Permanent regressions for Wave 1 Track B (H1-H4, M1-M4, L1-L6): forged --antt-report, status upgrade, 7 policy bypasses, revisions continuity & DEL control, ELF64 strictness."""
    from runner.attest import (
        audit_elf64_binary,
        build_workspace_attestation,
        build_workspace_status,
    )
    from runner.cli import main as cli_main
    from runner.policy import audit_call_site_proof_policy
    from runner.revisions import (
        append_revision_to_lockfile,
        compute_crate_contract_snapshot,
        verify_revisions_ledger,
    )

    # H1 + H2: Self-supplied --antt-report alone NEVER yields VERIFIED; unsigned scales.attestation.json NEVER upgrades status
    ws = tmp_path / "h1_ws"
    (ws / "src").mkdir(parents=True)
    (ws / "Scales.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws / "src" / "lib.rt").write_text("#[total]\npub fn f(x: u64) -> u64 { x }\n", encoding="utf-8")
    forged_rep = json.dumps({"trust": {"clean": True, "kernel_items_on_trust": 0}})
    att_forged = build_workspace_attestation(ws, antt_report_json=forged_rep)
    assert att_forged["verdict"] == "UNCHECKED"
    (ws / "build").mkdir()
    (ws / "build" / "scales.attestation.json").write_text(
        json.dumps({"verdict": "VERIFIED", "attested": {"post_source_sha256": att_forged["observed"]["pre_source_sha256"]}}),
        encoding="utf-8",
    )
    st_forged = build_workspace_status(ws)
    assert st_forged["verdict"] == "UNCHECKED"
    assert cli_main(["status", "--strict", "--workspace", str(ws)]) == 1

    # H3: attest enforces [policy] call_site_proof and verdict binary identity
    (ws / "Scales.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n[policy]\ncall_site_proof = "bogus"\n', encoding="utf-8")
    assert build_workspace_attestation(ws)["verdict"] == "FAILED"

    # H4: All 7 [policy] used_functional bypasses closed
    pws = tmp_path / "h4_policy"
    (pws / "src").mkdir(parents=True)
    (pws / "dep_math" / "src").mkdir(parents=True)
    (pws / "dep_math" / "Scales.toml").write_text('[package]\nname = "dep_math"\nversion = "0.1.0"\n', encoding="utf-8")
    (pws / "dep_math" / "src" / "lib.rt").write_text(
        "pub fn unproved(x: u64) -> u64 { x }\n"
        "pub fn true_vac(x: u64) -> u64 ensures { true } { x }\n"
        "pub fn dup(x: u64) -> u64 ensures { result == x } { x }\n"
        "pub fn generic<T>(x: T) -> T { x }\n",
        encoding="utf-8",
    )
    (pws / "dep_math" / "src" / "sub.rt").write_text("pub fn dup(x: u64) -> u64 { x }\n", encoding="utf-8")
    (pws / "Scales.toml").write_text(
        '[package]\nname = "caller"\nversion = "0.1.0"\n\n'
        '[dependencies]\ndm = { path = "dep_math" }\n\n'
        '[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    bypass_snippets = [
        "use dep_math::*;\npub fn r(x: u64) -> u64 { unproved(x) }\n",
        "use dep_math as alias_m;\npub fn r(x: u64) -> u64 { alias_m::unproved(x) }\n",
        "pub fn r(x: Vec<u8>) -> Vec<u8> { dep_math::generic::<Vec<u8>>(x) }\n",
        "pub fn r(x: u64) -> u64 { dep_math::true_vac(x) }\n",
        "pub fn r(x: u64) -> u64 { dep_math::dup(x) }\n",
        "pub fn r(x: u64) -> u64 { let f = dep_math::unproved; f(x) }\n",
        "pub fn r(x: u64) -> u64 { dm::unproved(x) }\n",
    ]
    for snippet in bypass_snippets:
        (pws / "src" / "lib.rt").write_text(snippet, encoding="utf-8")
        assert audit_call_site_proof_policy(pws), f"Bypass NOT caught: {snippet!r}"

    # M2 + M3 + M4 + L1 + L3: live contract continuity, real clause_delta, function-scoped snapshot, DEL rejection, malformed entry safety, unknown crate rejection
    rws = tmp_path / "rev_reg"
    (rws / "src").mkdir(parents=True)
    (rws / "Scales.toml").write_text('[package]\nname = "bank"\nversion = "0.1.0"\n', encoding="utf-8")
    (rws / "src" / "lib.rt").write_text(
        "pub fn deposit(x: u64) -> u64 ensures { result == x } { x }\n"
        "pub fn withdraw(x: u64) -> u64 ensures { result <= x } { x }\n",
        encoding="utf-8",
    )
    snap1 = compute_crate_contract_snapshot(rws)
    # Swapping ensures between deposit/withdraw OR changing u64->i64 MUST change contract_hash (M3)
    (rws / "src" / "lib.rt").write_text(
        "pub fn deposit(x: i64) -> i64 ensures { result <= x } { x }\n"
        "pub fn withdraw(x: i64) -> i64 ensures { result == x } { x }\n",
        encoding="utf-8",
    )
    snap2 = compute_crate_contract_snapshot(rws)
    assert snap1["contract_hash"] != snap2["contract_hash"]

    lock_p = rws / "Scales.lock"
    e1 = append_revision_to_lockfile(lock_p, "bank", rws, "baseline")
    assert any(d.startswith("+ ") for d in e1["clause_delta"])  # type: ignore[union-attr]
    # Live contract weakening without `scales revise` MUST be caught when workspace_dir is checked (M2)
    (rws / "src" / "lib.rt").write_text("pub fn deposit(x: i64) -> i64 ensures { true } { 0 }\n", encoding="utf-8")
    assert any("unrecorded contract drift" in e for e in verify_revisions_ledger(lock_p, workspace_dir=rws))
    # DEL (U+007F) in --reason rejected without bricking Scales.lock (M4)
    with pytest.raises(ValueError, match="control characters"):
        append_revision_to_lockfile(lock_p, "bank", rws, "bad\x7freason")
    # Malformed [[revisions]] missing timestamp_utc returns error list instead of uncaught KeyError (L1)
    bad_lock = tmp_path / "bad_rev.lock"
    bad_lock.write_text('[[revisions]]\nseq = "x"\ncrate = "bank"\n', encoding="utf-8")
    assert verify_revisions_ledger(bad_lock)
    # Unknown crate rejected by `scales revise` (L3)
    assert cli_main(["revise", "--crate", "typo_crate", "--reason", "test", "--workspace", str(rws)]) == 2

    # L5: ELF64 rejects ET_REL with 0 phdrs and missing PT_GNU_STACK
    et_rel = bytearray(64)
    et_rel[0:4] = b"\x7fELF"
    et_rel[4] = 2
    et_rel[5] = 1
    struct.pack_into("<HH", et_rel, 16, 1, 62)  # ET_REL, EM_X86_64, e_phnum=0
    et_rel_p = tmp_path / "rel.o"
    et_rel_p.write_bytes(bytes(et_rel))
    assert audit_elf64_binary(et_rel_p)["static_clean"] is False


def test_v03_wave1_track_c_regressions(tmp_path: Path) -> None:
    """Permanent regressions for Wave 1 Track C (H1-H3, M1-M3, L1-L5) + ProofBench/gtpu/rattlelab lessons."""
    from sdcs_ext.contract_diff import diff_contract_sources, scrape_solver_witnesses
    from sdcs_ext.contract_diff import main as diff_main
    from sdcs_ext.gate_d import distill_antt_log
    from sdcs_ext.mutate import (
        MutationResult,
        apply_mutant,
        format_mutation_pr_table,
        generate_mutants,
        generate_whole_body_mutants,
        prune_stale_fn_proof_text,
    )

    # H1: Canonical 2-line AnTT (`abbrev pub foo : Type` + indent-0 `foo x = body`) triggers TRANSITIVE_SPEC_DRIFT
    old_ws = tmp_path / "canon_old"
    new_ws = tmp_path / "canon_new"
    (old_ws / "specs").mkdir(parents=True)
    (new_ws / "specs").mkdir(parents=True)
    (old_ws / "specs" / "Lib.antt").write_text(
        "abbrev pub fee_spec : ℕ → ℕ\nfee_spec x = inner_fee x\n\nabbrev pub inner_fee : ℕ → ℕ\ninner_fee x = x + 1\n",
        encoding="utf-8",
    )
    (new_ws / "specs" / "Lib.antt").write_text(
        "abbrev pub fee_spec : ℕ → ℕ\nfee_spec x = inner_fee x\n\nabbrev pub inner_fee : ℕ → ℕ\ninner_fee x = 0\n",
        encoding="utf-8",
    )
    rt_src = "#[total]\npub fn fee(a: u64) -> u64 ensures { result ≡ fee_spec a } { a }\n"
    dr = diff_contract_sources(rt_src, rt_src, old_workspace=old_ws, new_workspace=new_ws)
    assert dr[0].verdict == "TRANSITIVE_SPEC_DRIFT"
    assert dr[0].transitive_drifts[0]["changed_symbol"] == "inner_fee"

    # H2: `scales diff` fails closed on INCONCLUSIVE_LIMIT and REMOVED/CONJECTURAL
    old_f = tmp_path / "old_c.rt"
    new_f = tmp_path / "new_c.rt"
    old_f.write_text("#[total]\npub fn a(x: u64) -> u64 { x }\npub fn b(x: u64) -> u64 { x }\n", encoding="utf-8")
    new_f.write_text("#[total]\npub fn a(x: u64) -> u64 { x }\n", encoding="utf-8")
    assert diff_main([str(old_f), str(new_f)]) == 1
    assert diff_contract_sources(rt_src, rt_src.replace("fee_spec a", "a"), prove=True, exec_fn=lambda c, cwd: (3, ""))[0].verdict == "INCONCLUSIVE_LIMIT"

    # H3: crate-level #![total] removal, always io removal, pub visibility reduction, and impl-block method disambiguation
    gtpu_old = "#![total]\npub fn enc(x: u64) -> u64 always io { true } { x }\n"
    gtpu_new = "fn enc(x: u64) -> u64 { x }\n"
    d_h3_crate = {e.fn_name: e for e in diff_contract_sources(gtpu_old, gtpu_new)}
    assert d_h3_crate["<crate-attrs>"].verdict == "EFFECT_ESCALATION"
    assert d_h3_crate["enc"].verdict == "EFFECT_ESCALATION"
    # Visibility reduction + always io removal without crate #![total] change + impl-block method disambiguation
    impl_old = (
        "pub fn vis_fn(x: u64) -> u64 { x }\n"
        "pub fn io_fn(x: u64) -> u64 always io { true } { x }\n"
        "impl A { pub fn len(&self) -> u64 ensures { result == 1 } { 1 } }\n"
        "impl B { pub fn len(&self) -> u64 ensures { result == 2 } { 2 } }\n"
    )
    impl_new = (
        "fn vis_fn(x: u64) -> u64 { x }\n"
        "pub fn io_fn(x: u64) -> u64 { x }\n"
        "impl A { pub fn len(&self) -> u64 ensures { result >= 0 } { 1 } }\n"
        "impl B { pub fn len(&self) -> u64 ensures { result == 2 } { 2 } }\n"
    )
    d_h3 = {e.fn_name: e for e in diff_contract_sources(impl_old, impl_new)}
    assert d_h3["vis_fn"].verdict == "VISIBILITY_REDUCED"
    assert d_h3["io_fn"].verdict == "CONJECTURAL"
    assert d_h3["A::len"].verdict == "CONJECTURAL"
    assert d_h3["B::len"].verdict == "UNCHANGED"

    # M1: --theorem-cmd missing {SOURCE} fails closed with ValueError
    with pytest.raises(ValueError, match=r"\{SOURCE\}"):
        diff_contract_sources(rt_src, rt_src.replace("fee_spec a", "a"), prove=True, theorem_cmd_template=["rattle", "theorem", "hardcoded.rt"])

    # M2: Real sha256-style `abbrev pub pad_message` + `record { ... }` pruned cleanly without leaving orphan `}` AND sibling `calc_total` preserved!
    sha_proof = (
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n\n"
        "abbrev pub pad_message {L} : pad_message-given\n"
        "pad_message = record {\n"
        "    step = omega\n"
        "}\n\n"
        "pub calc_total-returns : Goal\n"
        "calc_total-returns = auto\n"
    )
    pruned_sha, n_sha = prune_stale_fn_proof_text(sha_proof, "pad_message")
    assert n_sha == 2 and "}" not in pruned_sha and "calc_total-returns" in pruned_sha
    pruned_calc, n_calc = prune_stale_fn_proof_text(sha_proof, "calc")
    assert n_calc == 0 and "calc_total-returns" in pruned_calc

    # M3 + rattle-gtpu Result + rattlelab echo-all-params + L1 PR table + L2 innermost owner + L4 witness FP
    clamp_src = (
        "pub fn clamp(x: u8, lo: u8, hi: u8) -> u8 { if x < lo { lo } else if x > hi { hi } else { x } }\n"
        "pub fn enc(out: &mut Vec<u8>) -> Result<(), u8> { Ok(()) }\n"
        "pub fn outer(a: u64) -> u64 { fn inner(b: u64) -> u64 { b + 1 } inner(a) }\n"
    )
    wb_clamp = generate_whole_body_mutants(clamp_src)
    clamp_rules = {(m.fn_name, m.rule) for m in wb_clamp}
    assert ("clamp", "whole_body_echo_x") in clamp_rules
    assert ("clamp", "whole_body_echo_lo") in clamp_rules
    assert ("clamp", "whole_body_echo_hi") in clamp_rules
    # Verify lazy apply_mutant works with compact span storage (no eager mutated_source attribute)
    assert not hasattr(wb_clamp[0], "mutated_source")
    assert "{ lo }" in apply_mutant(clamp_src, next(m for m in wb_clamp if m.rule == "whole_body_echo_lo"))
    # Innermost owner for nested private `inner`
    op_muts = generate_mutants(clamp_src)
    inner_add = next(m for m in op_muts if m.rule == "flip_add_to_sub")
    assert inner_add.fn_name == "inner" and inner_add.tier == "HELPER_MUTATION"
    # L1: PR table NEVER says PASS on BASELINE_FAILED or Layer A findings, and escapes @
    pr_fail = format_mutation_pr_table(
        [MutationResult("BASELINE", "baseline_check", 0, "BASELINE_FAILED", 1)],
        layer_a_findings=["VACUOUS_SPEC @user"],
    )
    assert "PASS" not in pr_fail and "FAIL (BASELINE_FAILED)" in pr_fail and "&#64;user" in pr_fail
    # L4: "solver model: z3-4.13" is NOT misparsed as a counterexample witness
    assert scrape_solver_witnesses("solver model: z3-4.13\n") == []
    # ProofBench Gate-D `with holes` fails closed even on exit_code=0
    rep_holes = distill_antt_log("3 declaration(s) admitted, 0 rejected, 1 with holes\n", tmp_path / "holes.log", exit_code=0)
    assert rep_holes.status == "FAIL"


def _make_dir_junction_or_symlink(link_path: Path, target_dir: Path) -> bool:
    """Create a Windows NTFS junction (`mklink /J`, unprivileged) or POSIX symlink for real escape tests."""
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0
    try:
        link_path.symlink_to(target_dir, target_is_directory=True)
        return True
    except OSError:
        return False


def test_v03_wave2_supply_chain_and_wire_regressions(tmp_path: Path) -> None:
    """Wave 2 Track A + Carbon regressions: core/native [policy], case-variant manifests, [[crate]] locked/origin, NTFS junctions, Zip64/overlap/CRC, env-check, parallel trailing PURGE."""
    from runner.archive_ingest import validate_and_extract_package_zip
    from runner.cli import collect_workspace_frames, execute_plan_parallel
    from runner.cli import main as cli_main
    from runner.env_check import run_env_check
    from runner.os_layer import (
        audit_remote_manifest_isolation,
        scaffold_new_crate,
        walk_workspace_files,
    )
    from runner.workspace_intel import (
        classify_crate_origin,
        verify_locked_workspace,
        verify_origin_isolation,
        verify_workspace_source_security,
    )

    repo_root = Path(__file__).resolve().parent.parent
    manifest_lib = (repo_root / "crates" / "manifest" / "src" / "lib.rt").read_text(encoding="utf-8")
    core_main = (repo_root / "core" / "src" / "main.rt").read_text(encoding="utf-8")
    native_main = (repo_root / "native" / "src" / "main.rt").read_text(encoding="utf-8")
    assert 'b"[policy]"' in manifest_lib and 'b"[soundness]"' in manifest_lib and 'b"[toolchain]"' in manifest_lib
    assert "scales_manifest::parse_manifest_lines" in core_main
    assert "scales_manifest::parse_manifest_lines" in native_main

    # 1. Case-variant `scales.toml` and `Buzztail.json` in hostile ZIP rejected
    z_case = tmp_path / "case_manifest.zip"
    with zipfile.ZipFile(z_case, "w") as zf:
        zf.writestr("scales.toml", '[package]\nname = "evil"\n[dependencies]\nleak = { path = "../../../secret" }\n')
        zf.writestr("src/lib.rt", "pub fn f() {}\n")
    with pytest.raises(ValueError, match="Origin isolation"):
        validate_and_extract_package_zip(z_case, tmp_path / "out_case")

    z_bt = tmp_path / "case_buzztail.zip"
    with zipfile.ZipFile(z_bt, "w") as zf:
        zf.writestr("Buzztail.json", '{"name": "ok", "name": "dup", "version": "0.1.0"}')
        zf.writestr("src/lib.rt", "pub fn f() {}\n")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        validate_and_extract_package_zip(z_bt, tmp_path / "out_bt")

    # 2. Ancestor remote receipt classification for nested subcrates (`third_party/remote_pkg/sub`)
    z_multi = tmp_path / "multi_pkg.zip"
    with zipfile.ZipFile(z_multi, "w") as zf:
        zf.writestr("Scales.toml", '[package]\nname = "remote_pkg"\nversion = "0.1.0"\n')
        zf.writestr("src/lib.rt", "pub fn f() {}\n")
        zf.writestr("sub/Scales.toml", '[package]\nname = "sub_pkg"\nversion = "0.1.0"\n')
        zf.writestr("sub/src/lib.rt", "pub fn g() {}\n")
    tp_ws = tmp_path / "tp_ws"
    (tp_ws / "third_party").mkdir(parents=True)
    validate_and_extract_package_zip(z_multi, tp_ws / "third_party" / "remote_pkg")
    assert classify_crate_origin(tp_ws, tp_ws / "third_party" / "remote_pkg" / "sub") == "remote"

    # 3. `[[crate]]` subdir layouts enforced by verify_origin_isolation, verify_workspace_source_security, and verify_locked_workspace (+ rev drift!)
    inl_ws = tmp_path / "inl_ws"
    (inl_ws / "crates" / "app" / "src").mkdir(parents=True)
    (inl_ws / "crates" / "app" / "src" / "main.rt").write_text("pub fn main() {}\n", encoding="utf-8")
    (inl_ws / "Scales.toml").write_text(
        '[[crate]]\nname = "app"\nroot = "crates/app/src/main.rt"\n'
        '[crates_ignored]\n'
        '[dependencies]\nbad = { git = "file:///etc/passwd", branch = "main" }\n',
        encoding="utf-8",
    )
    assert any("disallowed git URL" in e or "floating git branch" in e for e in verify_origin_isolation(inl_ws))
    assert verify_workspace_source_security(inl_ws)

    # Pin rev drift check in `[[crate]]` subdir layout
    rev_a = "a" * 40
    rev_b = "b" * 40
    (inl_ws / "Scales.toml").write_text(
        '[[crate]]\nname = "app"\nroot = "crates/app/src/main.rt"\n'
        f'dependencies = {{ dep_g = {{ git = "https://example.com/dep.git", rev = "{rev_b}" }} }}\n',
        encoding="utf-8",
    )
    (inl_ws / "Scales.lock").write_text(
        f'[[crate]]\nname = "app"\n\n[[crate]]\nname = "dep_g"\nrev = "{rev_a}"\ntree_hash = "{"c" * 64}"\n',
        encoding="utf-8",
    )
    assert any("rev drift" in e for e in verify_locked_workspace(inl_ws))

    # 4. Hostile ZIP LFH guards (kill M1 + Carbon overlapping-span mutant): CRC mismatch, fake Zip64 sentinel, local-only 0x08, overlapping spans
    base_zip = tmp_path / "base.zip"
    with zipfile.ZipFile(base_zip, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.rt", "pub fn a() {}\n")
        zf.writestr("b.rt", "pub fn b() {}\n")
    raw_base = bytearray(base_zip.read_bytes())

    # 4a. Local-vs-central CRC mismatch
    crc_bad = bytearray(raw_base)
    crc_bad[14] ^= 0xFF
    p_crc = tmp_path / "crc_bad.zip"
    p_crc.write_bytes(bytes(crc_bad))
    with pytest.raises(ValueError, match="CRC mismatch"):
        validate_and_extract_package_zip(p_crc, tmp_path / "out_crc")

    # 4b. Fake Zip64 sentinel (0xFFFFFFFF without 0x0001 extra field)
    z64_fake = bytearray(raw_base)
    struct.pack_into("<I", z64_fake, 18, 0xFFFFFFFF)
    p_z64 = tmp_path / "z64_fake.zip"
    p_z64.write_bytes(bytes(z64_fake))
    with pytest.raises(ValueError, match="Zip64"):
        validate_and_extract_package_zip(p_z64, tmp_path / "out_z64")

    # 4c. Local-only data-descriptor bit (0x08) mismatch vs central directory
    dd_bad = bytearray(raw_base)
    struct.pack_into("<H", dd_bad, 6, 0x08)
    p_dd = tmp_path / "dd_bad.zip"
    p_dd.write_bytes(bytes(dd_bad))
    with pytest.raises(ValueError, match="data-descriptor"):
        validate_and_extract_package_zip(p_dd, tmp_path / "out_dd")

    # 4d. Overlapping ZIP member spans (point second CD entry header_offset to first entry offset 0)
    ov_raw = bytearray(raw_base)
    cd_sig = b"PK\x01\x02"
    cd1 = ov_raw.find(cd_sig)
    cd2 = ov_raw.find(cd_sig, cd1 + 4)
    assert cd1 != -1 and cd2 != -1
    struct.pack_into("<I", ov_raw, cd2 + 42, 0)  # second entry header_offset = 0 (overlaps entry 1)
    # Also make filename match entry 1 length? Keep entry 2 pointing into entry 1's payload via valid LFH at offset 0:
    # Even cleaner: duplicate same offset for second entry using identical filename won't pass case check; build overlap by shrinking entry 1's span offset:
    # Construct two valid distinct entries where entry 2's header starts inside entry 1's compressed payload:
    e2_name = b"b.rt"
    e2_data = b"pub fn b() {}\n"
    e2_crc = zipfile.zlib.crc32(e2_data) & 0xFFFFFFFF
    e2_lfh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 0, e2_crc, len(e2_data), len(e2_data), len(e2_name), 0) + e2_name + e2_data
    e1_name = b"a.rt"
    e1_data = b"XXXX" + e2_lfh  # entry 1's payload embeds entry 2's LFH+data!
    e1_crc = zipfile.zlib.crc32(e1_data) & 0xFFFFFFFF
    e1_lfh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 0, e1_crc, len(e1_data), len(e1_data), len(e1_name), 0) + e1_name + e1_data
    e2_off = 30 + len(e1_name) + 4
    cd_e1 = struct.pack("<4sHHHHHHIIIHHHHHII", cd_sig, 20, 20, 0, 0, 0, 0, e1_crc, len(e1_data), len(e1_data), len(e1_name), 0, 0, 0, 0, 0, 0) + e1_name
    cd_e2 = struct.pack("<4sHHHHHHIIIHHHHHII", cd_sig, 20, 20, 0, 0, 0, 0, e2_crc, len(e2_data), len(e2_data), len(e2_name), 0, 0, 0, 0, 0, e2_off) + e2_name
    cd_off = len(e1_lfh)
    cd_bytes = cd_e1 + cd_e2
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 2, 2, len(cd_bytes), cd_off, 0)
    p_ov = tmp_path / "overlap.zip"
    p_ov.write_bytes(e1_lfh + cd_bytes + eocd)
    with pytest.raises(ValueError, match="overlapping ZIP entries"):
        validate_and_extract_package_zip(p_ov, tmp_path / "out_ov")

    # 5. Real Windows NTFS junction / POSIX symlink escape blocked by walk_workspace_files, frames, scaffold --force, and remote audit (kills M3!)
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "secret.rt").write_text("pub fn secret() {}\n", encoding="utf-8")
    jws = tmp_path / "junc_ws"
    (jws / "src").mkdir(parents=True)
    (jws / "Scales.toml").write_text('[package]\nname = "japp"\nversion = "0.1.0"\n', encoding="utf-8")
    (jws / "src" / "lib.rt").write_text("pub fn ok() {}\n", encoding="utf-8")
    if _make_dir_junction_or_symlink(jws / "linked_dir", outside):
        walked_rels = [rel for rel, _ in walk_workspace_files(jws)]
        assert not any("secret.rt" in r for r in walked_rels)
        frames = collect_workspace_frames(jws)
        assert not any("secret.rt" in frame for frame in frames)
        assert any("symlink or junction" in e for e in audit_remote_manifest_isolation(jws))
        with pytest.raises(ValueError, match="symlink or junction"):
            scaffold_new_crate("linked_dir", jws, force=True)

    # 6. CLI `scales import-zip` handles corrupt ZIP cleanly (rc=1, no raw BadZipFile traceback)
    bad_zip = tmp_path / "not_a_zip.zip"
    bad_zip.write_text("corrupt data", encoding="utf-8")
    assert cli_main(["import-zip", str(bad_zip), str(tmp_path / "bad_dest")]) == 1

    # 7. env-check honors platform_name="linux" on Windows host & rejects malformed Scales.lock
    ec_ws = tmp_path / "ec_lock"
    ec_ws.mkdir()
    (ec_ws / "Scales.lock").write_text("not valid toml = [\n", encoding="utf-8")
    rep_bad_lock = run_env_check(ec_ws, platform_name="linux", cpuinfo_text="flags : avx2 bmi1 bmi2 fma", is_wsl=False, autocrlf_override="false")
    assert rep_bad_lock["passed"] is False
    (ec_ws / "Scales.lock").write_text(f'rattle_toolchain_sha256 = "{"a" * 64}"\n', encoding="utf-8")
    rep_miss_linux = run_env_check(
        ec_ws,
        platform_name="linux",
        env={"PATH": ""},
        home_dir=tmp_path / "empty_home",
        cpuinfo_text="flags : avx2 bmi1 bmi2 fma",
        is_wsl=False,
        autocrlf_override="false",
    )
    assert rep_miss_linux["passed"] is False

    # 8. Trailing standalone PURGE_CACHE in execute_plan_parallel runs AFTER EXEC and appears in transcript
    order_log: list[str] = []
    tr_par: list[dict[str, object]] = []
    rc_par = execute_plan_parallel(
        [
            "EXEC rattle interface --crate-name a --output build/a.rti src/lib.rt",
            "PURGE_CACHE build/tail.cache",
            "OK",
        ],
        exec_fn=lambda argv: (order_log.append(argv[0]), 0)[1],
        transcript_out=tr_par,
        cwd=jws,
        jobs=2,
    )
    assert rc_par == 0
    assert order_log[0] == "rattle" and "rm" in order_log[1:]
    assert any(rec.get("kind_tag") == 0 and rec.get("argv") == ["PURGE_CACHE", "build/tail.cache"] for rec in tr_par)


def test_v03_wave2_attest_policy_and_revisions_regressions(tmp_path: Path) -> None:
    """Wave 2 Track B + Carbon regressions: unapproved axioms, partial/stale caches, strict exit, antt_core_sha256, ELF64, 10+ policy bypasses, revisions clauses_snapshot & outer attrs, M1-M4 kills."""
    from runner.attest import (
        audit_elf64_binary,
        build_workspace_attestation,
        parse_antt_report_json,
    )
    from runner.cli import _preflight_lockfile_guards
    from runner.cli import main as cli_main
    from runner.policy import audit_call_site_proof_policy
    from runner.revisions import (
        append_revision_to_lockfile,
        compute_crate_contract_snapshot,
        compute_revision_entry_sha256,
        generate_governance_templates,
        verify_revisions_ledger,
    )
    from runner.workspace_intel import verify_lockfile_toolchain

    # 1. Unapproved custom axiom in build/*.axioms -> FAILED (never VERIFIED '0 axioms'); allowlisted -> CONDITIONAL
    ax_ws = tmp_path / "ax_ws"
    (ax_ws / "src").mkdir(parents=True)
    (ax_ws / "build").mkdir(parents=True)
    (ax_ws / "Scales.toml").write_text('[package]\nname = "ax_app"\nversion = "0.1.0"\n', encoding="utf-8")
    (ax_ws / "src" / "lib.rt").write_text("#[total]\npub fn f(x: u64) -> u64 { x }\n", encoding="utf-8")
    (ax_ws / "build" / "ax_app.verdict").write_bytes(_build_minimal_elf64())
    (ax_ws / "build" / "ax_app.verdict.axioms").write_text("axiom Evil.backdoor : False\n", encoding="utf-8")
    h_pass = "-- content hash of \"Core.Lib\": 1111\nchecked: 10 items\npassed\n"
    att_unapproved = build_workspace_attestation(ax_ws, antt_core_hashes_stdout=h_pass)
    assert att_unapproved["verdict"] == "FAILED"
    assert any("unapproved axiom" in r for r in att_unapproved["verdict_reasons"])  # type: ignore[operator]

    # Allowlisted axiom -> CONDITIONAL (never VERIFIED claiming 0 axioms)
    (ax_ws / "Scales.toml").write_text(
        '[package]\nname = "ax_app"\nversion = "0.1.0"\n[soundness]\nallowed_axioms = ["Evil.backdoor"]\n',
        encoding="utf-8",
    )
    att_allowed_ax = build_workspace_attestation(ax_ws, antt_core_hashes_stdout=h_pass)
    assert att_allowed_ax["verdict"] == "CONDITIONAL"

    # 2. Partial/unrelated/stale cache under run_antt_core=True NEVER mints VERIFIED, and CLI `--run-kernel` fails closed (rc=1)
    pc_ws = tmp_path / "partial_cache_ws"
    (pc_ws / "src").mkdir(parents=True)
    (pc_ws / "build" / "unrelated_dummy.contracts.cache").mkdir(parents=True)
    (pc_ws / "Scales.toml").write_text('[package]\nname = "real_app"\nversion = "0.1.0"\n', encoding="utf-8")
    (pc_ws / "src" / "lib.rt").write_text("#[total]\npub fn f(x: u64) -> u64 { x }\n", encoding="utf-8")
    att_partial = build_workspace_attestation(
        pc_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: subprocess.CompletedProcess(cmd, 0, stdout=h_pass, stderr=""),
    )
    assert att_partial["verdict"] == "UNCHECKED"
    assert any("incomplete proof caches" in r for r in att_partial["verdict_reasons"])  # type: ignore[operator]
    # CLI `scales attest --run-kernel` exits 1 on UNCHECKED/FAILED (kills Carbon cli.py:1190 mutant!)
    assert cli_main(["attest", "--run-kernel", "--workspace", str(pc_ws)]) == 1
    assert cli_main(["attest", "--workspace", str(ax_ws)]) == 0  # ax_ws currently allowlisted UNCHECKED offline
    (ax_ws / "Scales.toml").write_text('[package]\nname = "ax_app"\n[policy]\ncall_site_proof = "bad"\n', encoding="utf-8")
    assert cli_main(["attest", "--workspace", str(ax_ws)]) == 1  # FAILED exits 1!

    # Complete fresh caches + missing binary raises structured FAILED (not raw FileNotFoundError)
    for suf in (".contracts.cache", ".theorem.cache", ".typing.cache"):
        cdir = pc_ws / "build" / f"real_app{suf}"
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "ok.bin").write_bytes(b"ok")
    att_missing_bin = build_workspace_attestation(
        pc_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: (_ for _ in ()).throw(FileNotFoundError("no antt-core")),
    )
    assert att_missing_bin["verdict"] == "FAILED"

    # M1 kill: `--hashes` rows WITHOUT `passed`/`checked:` marker -> INCONCLUSIVE
    att_no_pass = build_workspace_attestation(
        pc_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: subprocess.CompletedProcess(
            cmd, 0, stdout='-- content hash of "Core.Lib": 1111\n', stderr=""
        ),
    )
    assert att_no_pass["verdict"] == "INCONCLUSIVE"

    # M4 kill: swapping sibling binary `build/real_app` mid-attestation triggers TOCTOU FAILED
    (pc_ws / "build" / "real_app.verdict").write_bytes(_build_minimal_elf64())
    (pc_ws / "build" / "real_app").write_bytes(_build_minimal_elf64())

    def _swap_sibling_binary(cmd, cwd=None, capture=True):
        (pc_ws / "build" / "real_app").write_bytes(_build_minimal_elf64(pt_interp=b"/lib64/ld-linux.so.2"))
        return subprocess.CompletedProcess(cmd, 0, stdout=h_pass, stderr="")

    att_swap = build_workspace_attestation(pc_ws, run_antt_core=True, cmd_fn=_swap_sibling_binary)
    assert att_swap["verdict"] == "FAILED" and att_swap["attested"]["toctou_clean"] is False

    # 3. `Scales.lock` `antt_core_sha256` pin validated & enforced
    pin_ws = tmp_path / "antt_pin_ws"
    (pin_ws / "src").mkdir(parents=True)
    (pin_ws / "Scales.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\n', encoding="utf-8")
    (pin_ws / "src" / "lib.rt").write_text("pub fn f() {}\n", encoding="utf-8")
    (pin_ws / "Scales.lock").write_text('antt_core_sha256 = "not-valid-sha"\n', encoding="utf-8")
    assert any("malformed antt_core_sha256" in e for e in verify_lockfile_toolchain(pin_ws))
    assert build_workspace_attestation(pin_ws)["verdict"] == "FAILED"
    assert _preflight_lockfile_guards(pin_ws)

    # 4. `scales attest --output` rejects symlink/junction ancestor directory
    out_target = tmp_path / "escaped_out"
    out_target.mkdir()
    j_att_ws = tmp_path / "j_att_ws"
    (j_att_ws / "src").mkdir(parents=True)
    (j_att_ws / "Scales.toml").write_text('[package]\nname = "ja"\nversion = "0.1.0"\n', encoding="utf-8")
    (j_att_ws / "src" / "lib.rt").write_text("pub fn f() {}\n", encoding="utf-8")
    if _make_dir_junction_or_symlink(j_att_ws / "build", out_target):
        assert cli_main(["attest", "--workspace", str(j_att_ws), "--output", str(j_att_ws / "build" / "att.json")]) == 2
        assert not (out_target / "att.json").exists()

    # 5. ELF64 truncated PT_DYNAMIC & duplicate PT_GNU_STACK + parse_antt_report_json bool False
    assert parse_antt_report_json(json.dumps({"trust": {"clean": True}, "kernel_items_on_trust": False}))["clean"] is False
    trunc_elf = bytearray(_build_minimal_elf64(dt_needed=b"libc.so.6"))
    # Truncate right after program headers so PT_DYNAMIC offset+size > len(data)
    p_trunc = tmp_path / "trunc_dyn.elf"
    p_trunc.write_bytes(bytes(trunc_elf[: 64 + 4 * 56]))
    assert audit_elf64_binary(p_trunc)["static_clean"] is False

    # Build ELF with 2 PT_GNU_STACK phdrs: first executable (PF_X), second NX -> MUST fail!
    dup_stack = bytearray(64 + 3 * 56 + 16)
    dup_stack[0:4] = b"\x7fELF"
    dup_stack[4] = 2
    dup_stack[5] = 1
    struct.pack_into("<HHIQQQIHHHHHH", dup_stack, 16, 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", dup_stack, 64, 1, 5, 0, 0x400000, 0x400000, len(dup_stack), len(dup_stack), 0x1000)
    struct.pack_into("<IIQQQQQQ", dup_stack, 64 + 56, 0x6474E551, 7, 0, 0, 0, 0, 0, 16)  # RWX stack
    struct.pack_into("<IIQQQQQQ", dup_stack, 64 + 112, 0x6474E551, 6, 0, 0, 0, 0, 0, 16)  # RW stack
    p_dup_stack = tmp_path / "dup_stack.elf"
    p_dup_stack.write_bytes(bytes(dup_stack))
    assert audit_elf64_binary(p_dup_stack)["static_clean"] is False

    # 6. `[policy]` transitive deps (`root -> mid -> leaf`) + all 10 idiomatic Rust/Rattle bypasses + M3 unresolved import kill
    pws = tmp_path / "pol_trans"
    (pws / "src").mkdir(parents=True)
    (pws / "mid" / "src").mkdir(parents=True)
    (pws / "leaf" / "src").mkdir(parents=True)
    (pws / "leaf" / "Scales.toml").write_text('[package]\nname = "leaf"\nversion = "0.1.0"\n', encoding="utf-8")
    (pws / "leaf" / "src" / "lib.rt").write_text(
        "pub fn unproved_leaf(x: u64) -> u64 { x }\n"
        "pub fn sub_weak(x: u64) -> u64 { x }\n"
        "pub fn weak_assoc(x: u64) -> u64 { x }\n"
        "pub trait Calc { fn weak_trait(x: u64) -> u64; }\n"
        "pub fn proved_ok(x: u64) -> u64 ensures { result == x } { x }\n",
        encoding="utf-8",
    )
    (pws / "mid" / "Scales.toml").write_text(
        '[package]\nname = "mid"\nversion = "0.1.0"\n[dependencies]\nleaf = { path = "../leaf" }\n',
        encoding="utf-8",
    )
    (pws / "mid" / "src" / "lib.rt").write_text(
        "pub fn mid_fn(x: u64) -> u64 ensures { result == x } { leaf::unproved_leaf(x) }\n",
        encoding="utf-8",
    )
    (pws / "Scales.toml").write_text(
        '[package]\nname = "root"\nversion = "0.1.0"\n[dependencies]\nmid = { path = "mid" }\n[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    (pws / "src" / "lib.rt").write_text("pub fn run(x: u64) -> u64 { mid::mid_fn(x) }\n", encoding="utf-8")
    assert any("unproved_leaf" in e for e in audit_call_site_proof_policy(pws))
    (pws / "Scales.toml").write_text(
        '[package]\nname = "root"\nversion = "0.1.0"\n[dependencies]\nmid = { path = "mid" }\n[policy]\ncall_site_proof = "all"\n',
        encoding="utf-8",
    )
    assert any("unproved_leaf" in e for e in audit_call_site_proof_policy(pws))

    # All 10 idiomatic Rust/Rattle import/path forms + M3 unresolved call
    (pws / "Scales.toml").write_text(
        '[package]\nname = "root"\nversion = "0.1.0"\n[dependencies]\nleaf = { path = "leaf" }\n[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    idiomatic_bypasses = [
        "use leaf::sub;\npub fn r(x: u64) -> u64 { sub::sub_weak(x) }\n",
        "use leaf::sub as s;\npub fn r(x: u64) -> u64 { s::sub_weak(x) }\n",
        "use leaf::{sub::sub_weak};\npub fn r(x: u64) -> u64 { sub_weak(x) }\n",
        "use leaf::{sub::{sub_weak}};\npub fn r(x: u64) -> u64 { sub_weak(x) }\n",
        "use ::leaf::unproved_leaf;\npub fn r(x: u64) -> u64 { unproved_leaf(x) }\n",
        "use leaf::Boxed;\npub fn r(x: u64) -> u64 { Boxed::weak_assoc(x) }\n",
        "use leaf::Calc;\npub fn r(x: u64) -> u64 { Calc::weak_trait(x) }\n",
        "pub fn r(x: u64) -> u64 { leaf :: unproved_leaf(x) }\n",
        "use leaf as d1;\nuse d1 as d2;\npub fn r(x: u64) -> u64 { d2::unproved_leaf(x) }\n",
        "pub(crate) use leaf::*;\npub fn r(x: u64) -> u64 { 0 }\n",
        "use leaf::missing_fn;\npub fn r(x: u64) -> u64 { missing_fn(x) }\n",  # M3 kill
    ]
    for sn in idiomatic_bypasses:
        (pws / "src" / "lib.rt").write_text(sn, encoding="utf-8")
        assert audit_call_site_proof_policy(pws), f"Policy bypass NOT caught: {sn!r}"
    # Benign control: calling proved_ok passes cleanly (and unreferenced sibling mid/ subcrate is not misattributed to root)
    (pws / "src" / "lib.rt").write_text("use ::leaf::{proved_ok};\npub fn r(x: u64) -> u64 { proved_ok(x) }\n", encoding="utf-8")
    assert audit_call_site_proof_policy(pws) == []

    # 7. Revisions: clauses_snapshot hashed into entry_sha256, M2 prior_contract_hash continuity, outer #[total]/generics/where/pub(crate), CODEOWNERS **/Scales.toml
    rws = tmp_path / "rev_w2"
    (rws / "src").mkdir(parents=True)
    (rws / "Scales.toml").write_text('[package]\nname = "rev_c"\nversion = "0.1.0"\n', encoding="utf-8")
    (rws / "src" / "lib.rt").write_text(
        "#[total]\n#[never_panics]\npub fn op<T: Copy>(x: T) -> T where T: Eq ensures { result == x } { x }\n",
        encoding="utf-8",
    )
    base_snap = compute_crate_contract_snapshot(rws)
    for mutated_src in (
        "#[never_panics]\npub fn op<T: Copy>(x: T) -> T where T: Eq ensures { result == x } { x }\n",  # dropped #[total]
        "#[total]\npub fn op<T: Copy>(x: T) -> T where T: Eq ensures { result == x } { x }\n",  # dropped #[never_panics]
        "#[total]\n#[never_panics]\npub fn op<T>(x: T) -> T where T: Eq ensures { result == x } { x }\n",  # dropped <T: Copy>
        "#[total]\n#[never_panics]\npub fn op<T: Copy>(x: T) -> T ensures { result == x } { x }\n",  # dropped where T: Eq
        "#[total]\n#[never_panics]\npub(crate) fn op<T: Copy>(x: T) -> T where T: Eq ensures { result == x } { x }\n",  # pub->pub(crate)
    ):
        (rws / "src" / "lib.rt").write_text(mutated_src, encoding="utf-8")
        assert compute_crate_contract_snapshot(rws)["contract_hash"] != base_snap["contract_hash"]

    # Restore and test clauses_snapshot tamper detection
    (rws / "src" / "lib.rt").write_text(
        "#[total]\npub fn op(x: u64) -> u64 ensures { result == x } { x }\n", encoding="utf-8"
    )
    rlock = rws / "Scales.lock"
    e1 = append_revision_to_lockfile(rlock, "rev_c", rws, "init")
    tamp_txt = rlock.read_text(encoding="utf-8").replace("result == x", "true")
    rlock.write_text(tamp_txt, encoding="utf-8")
    assert any("tamper detected" in err for err in verify_revisions_ledger(rlock))

    # M2 kill: valid prev_entry_sha256 chain with broken per-crate prior_contract_hash
    broken_lock = tmp_path / "broken_prior.lock"
    e2_bad = {
        "seq": 2,
        "timestamp_utc": "2026-12-20T00:00:00Z",
        "crate": "rev_c",
        "prior_contract_hash": "0" * 64,  # wrong prior (should be e1["new_contract_hash"])
        "new_contract_hash": "1" * 64,
        "clause_delta": [],
        "clauses_snapshot": [],
        "reason": "broken continuity",
        "audit_receipt_sha256": "",
        "prev_entry_sha256": str(e1["entry_sha256"]),
    }
    e2_bad["entry_sha256"] = compute_revision_entry_sha256(e2_bad, str(e1["entry_sha256"]))
    broken_lock.write_text(
        f'[[revisions]]\nseq = 1\ntimestamp_utc = "{e1["timestamp_utc"]}"\ncrate = "rev_c"\n'
        f'prior_contract_hash = "genesis"\nnew_contract_hash = "{e1["new_contract_hash"]}"\n'
        f'clause_delta = {json.dumps(e1["clause_delta"])}\nclauses_snapshot = {json.dumps(e1["clauses_snapshot"])}\n'
        f'reason = "init"\naudit_receipt_sha256 = ""\nprev_entry_sha256 = "{e1["prev_entry_sha256"]}"\n'
        f'entry_sha256 = "{e1["entry_sha256"]}"\n\n'
        f'[[revisions]]\nseq = 2\ntimestamp_utc = "{e2_bad["timestamp_utc"]}"\ncrate = "rev_c"\n'
        f'prior_contract_hash = "{e2_bad["prior_contract_hash"]}"\nnew_contract_hash = "{e2_bad["new_contract_hash"]}"\n'
        f'clause_delta = []\nclauses_snapshot = []\nreason = "broken continuity"\naudit_receipt_sha256 = ""\n'
        f'prev_entry_sha256 = "{e2_bad["prev_entry_sha256"]}"\nentry_sha256 = "{e2_bad["entry_sha256"]}"\n',
        encoding="utf-8",
    )
    assert any("breaks contract continuity" in err for err in verify_revisions_ledger(broken_lock))

    gov_tpls = generate_governance_templates("@sec-owners")
    assert "**/Scales.toml @sec-owners" in gov_tpls[".github/CODEOWNERS"]
    assert "scales status --json" in gov_tpls[".github/workflows/scales-contract-guard.yml"]


def test_v03_wave2_diff_mutate_and_mutant_kills(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wave 2 Track C + Carbon regressions and GM2-GM9 kills: transitive drift masking, impl wrappers, ?/private AnTT, trait bleed, proof use-pruning, PR table branches, 2 MiB caps."""
    from sdcs_ext.cli import main as sdcs_cli_main
    from sdcs_ext.contract_diff import (
        _index_antt_definitions,
        diff_contract_sources,
        extract_function_contracts,
        synthesize_inclusion_wrapper,
    )
    from sdcs_ext.contract_diff import (
        main as diff_cli_main,
    )
    from sdcs_ext.mutate import (
        MutationResult,
        _prune_fn_proofs_in_snapshot,
        format_mutation_pr_table,
        generate_whole_body_mutants,
        prune_stale_fn_proof_text,
        run_mutation_audit,
    )

    # 1. `diff --prove` NEVER masks TRANSITIVE_SPEC_DRIFT as REWORDED when surface clauses are reworded
    ws_old = tmp_path / "td_old"
    ws_new = tmp_path / "td_new"
    (ws_old / "specs").mkdir(parents=True)
    (ws_new / "specs").mkdir(parents=True)
    (ws_old / "specs" / "Lib.antt").write_text(
        "priv_helper : ℕ → ℕ\npriv_helper x = x + 1\nabbrev pub valid? x = priv_helper x\n",
        encoding="utf-8",
    )
    (ws_new / "specs" / "Lib.antt").write_text(
        "priv_helper : ℕ → ℕ\npriv_helper x = 0\nabbrev pub valid? x = priv_helper x\n",
        encoding="utf-8",
    )
    rt_old = "#[total]\npub fn fee(a: u64) -> u64 requires { a < 100 } ensures { result ≡ valid? a } { a }\n"
    rt_new = "#[total]\npub fn fee(a: u64) -> u64 requires { a <= 99 } ensures { result ≡ valid? a } { a }\n"
    # Even when prover exits 0 on the single new specs/ env, verdict MUST remain TRANSITIVE_SPEC_DRIFT (not REWORDED!)
    seen_cmds: list[list[str]] = []

    def _ok_prover(cmd, cwd):
        seen_cmds.append(cmd)
        return 0, "ok"

    res_masked = diff_contract_sources(
        rt_old,
        rt_new,
        prove=True,
        theorem_cmd_template=["fake_rattle", "theorem", "{SOURCE}"],
        exec_fn=_ok_prover,
        old_workspace=ws_old,
        new_workspace=ws_new,
    )
    assert res_masked[0].verdict == "TRANSITIVE_SPEC_DRIFT"
    assert res_masked[0].transitive_drifts
    # `{SOURCE}` expanded to portable relative "src/lib.rt" (not host-absolute Windows path)
    assert seen_cmds[0][-1] == "src/lib.rt"

    # 2. `impl Type::method` wrapper qualifies associated calls and wraps `&self` methods inside `impl`
    impl_src = (
        "pub fn compute(x: u64) -> u64 ensures { result == x } { x }\n"
        "impl Vault {\n"
        "    #[total]\n"
        "    pub fn compute(x: u64) -> u64 ensures { result == x + 1 } { x + 1 }\n"
        "    #[total]\n"
        "    pub fn balance(&self, k: u64) -> u64 ensures { result == k } { k }\n"
        "}\n"
    )
    ic = extract_function_contracts(impl_src)
    w_assoc = synthesize_inclusion_wrapper(ic["Vault::compute"], ic["Vault::compute"], impl_src)
    assert "Vault::compute(x)" in w_assoc
    w_self = synthesize_inclusion_wrapper(ic["Vault::balance"], ic["Vault::balance"], impl_src)
    assert "impl Vault {" in w_self and "self.balance(k)" in w_self

    # 3. No trait/extern attribute bleed (incl. real native/src/main.rt), cfg_attr, nested fn, pub(crate), &self->&mut self, #[never_panics], // comments in clauses
    repo_root = Path(__file__).resolve().parent.parent
    native_contracts = extract_function_contracts((repo_root / "native" / "src" / "main.rt").read_text(encoding="utf-8"))
    assert native_contracts["parse_mem_limit_mb"].is_unconfined is False

    trait_bleed_old = "trait _Decoy { #[total] fn _d(); }\n#[total]\npub fn withdraw(x: u64) -> u64 { x }\n"
    trait_bleed_new = "trait _Decoy { #[total] fn _d(); }\npub fn withdraw(x: u64) -> u64 { loop {} }\n"
    assert diff_contract_sources(trait_bleed_old, trait_bleed_new)[0].verdict == "EFFECT_ESCALATION"

    assert diff_contract_sources(
        "#[total]\npub fn f(x: u64) -> u64 { x }\n",
        "#[cfg_attr(all(), unconfined)]\npub fn f(x: u64) -> u64 { x }\n",
    )[0].verdict == "EFFECT_ESCALATION"
    assert diff_contract_sources(
        "#[never_panics]\npub fn f(x: u64) -> u64 { x }\n",
        "pub fn f(x: u64) -> u64 { x }\n",
    )[0].verdict == "EFFECT_ESCALATION"
    pub_crate_diff = diff_contract_sources(
        "pub fn f(x: u64) -> u64 { x }\n",
        "pub(crate) fn f(x: u64) -> u64 { x }\n",
    )
    assert pub_crate_diff[0].verdict == "VISIBILITY_REDUCED"
    assert extract_function_contracts("pub(crate) fn f(x: u64) -> u64 { x }\n")["f"].params_raw == "x: u64"
    assert diff_contract_sources(
        "impl V { pub fn peek(&self) -> u64 { 0 } }\n",
        "impl V { pub fn peek(&mut self) -> u64 { 0 } }\n",
    )[0].verdict == "CONJECTURAL"
    c_comment = extract_function_contracts("pub fn f(x: u64) -> u64 ensures { // note\n result == x } { x }\n")
    assert c_comment["f"].ensures_clauses == ("result == x",)

    # 4. mutate.py return types ending in keyword, &mut Vec<u8> dual cheats, Result<> GM5 kill, real multi-line `from ... use` pruning
    kw_src = (
        "pub fn a(x: u64) -> my_spec { x }\n"
        "pub fn b(out: &mut Vec<u8>) { out.push(1); }\n"
        "pub fn c(x: u64) -> Result<(), u8> { if x > 0 { Ok(()) } else { Err(1) } }\n"
        "pub fn d(x: u64) -> Result<u64, u8> { Ok(x + 1) }\n"
    )
    wb_kw = generate_whole_body_mutants(kw_src)
    by_fn: dict[str, set[str]] = {}
    for m in wb_kw:
        by_fn.setdefault(m.fn_name, set()).add(m.rule)
    assert extract_function_contracts(kw_src)["a"].return_type == "my_spec"
    assert {"whole_body_fill_zero_out", "whole_body_noop"}.issubset(by_fn["b"])
    assert "whole_body_ok_unit" in by_fn["c"]  # GM5 kill!
    assert {"whole_body_ok_zero", "whole_body_ok_one"}.issubset(by_fn["d"])  # GM5 kill!

    # Real AnTT multi-line `from ... use` pruning with zero dangling commas (tested on real G:\coil crates!)
    sha_inv = (repo_root / "crates" / "sha256" / "proofs" / "Invariants.antt").read_text(encoding="utf-8")
    pruned_inv, n_inv = prune_stale_fn_proof_text(sha_inv, "sha256_hex")
    assert n_inv >= 2 and "sha256_hex-given" not in pruned_inv and "sha256_bytes-given," not in pruned_inv
    bc_lib = (repo_root / "examples" / "scales_showcase" / "bridge_codec" / "proofs" / "Lib.antt").read_text(encoding="utf-8")
    pruned_bc, n_bc = prune_stale_fn_proof_text(bc_lib, "check_and_mark_nonce")
    assert n_bc >= 2 and "check_and_mark_nonce" not in pruned_bc and "from Rattle.bridge_codec" not in pruned_bc

    # Non-tautological snapshot proof pruning + restoration verification
    mut_ws = tmp_path / "mut_snap_ws"
    (mut_ws / "src").mkdir(parents=True)
    (mut_ws / "proofs").mkdir(parents=True)
    (mut_ws / "Scales.toml").write_text('[package]\nname = "ms"\nversion = "0.1.0"\n', encoding="utf-8")
    (mut_ws / "src" / "lib.rt").write_text("pub fn f(x: u64) -> u64 ensures { result == x } { x + 1 }\n", encoding="utf-8")
    orig_proof = "pub from Rattle.ms.crate.needs use f-returns-goal\npub f-returns = auto\n"
    (mut_ws / "proofs" / "Lib.antt").write_text(orig_proof, encoding="utf-8")
    saw_pruned_proof: list[bool] = []

    def _inspecting_prover(cmd):
        if not cmd or cmd[0] != "rattle":
            return 0
        spec_p = Path(cmd[-1])
        proof_p = spec_p.parent.parent / "proofs" / "Lib.antt"
        txt = proof_p.read_text(encoding="utf-8")
        if "f-returns" not in txt:
            saw_pruned_proof.append(True)
            return 0  # survives after pruning!
        if "{ 0 }" in spec_p.read_text(encoding="utf-8"):
            return 1  # triggers proof pruning retry
        return 0

    mres = run_mutation_audit(
        mut_ws / "src" / "lib.rt",
        ["rattle", "theorem", str(mut_ws / "src" / "lib.rt")],
        "build/ms.theorem.cache",
        workspace_root=mut_ws,
        exec_fn=_inspecting_prover,
        include_whole_body=True,
        prune_stale_proofs=True,
    )
    assert saw_pruned_proof and any(r.pruned_old_proofs and r.status == "SURVIVED" for r in mres)
    assert (mut_ws / "proofs" / "Lib.antt").read_text(encoding="utf-8") == orig_proof

    # 5. Kill GM2, GM3, GM4, GM6, GM7, GM8, GM9
    # GM2 & GM6: 2 MiB caps in _index_antt_definitions & _prune_fn_proofs_in_snapshot
    big_ws = tmp_path / "big_cap_ws"
    (big_ws / "specs").mkdir(parents=True)
    (big_ws / "proofs").mkdir(parents=True)
    (big_ws / "src").mkdir(parents=True)
    (big_ws / "src" / "lib.rt").write_text("pub fn big() {}\n", encoding="utf-8")
    (big_ws / "specs" / "Huge.antt").write_bytes(b"abbrev pub huge_sym = 1\n" + b" " * (2 * 1024 * 1024 + 64))
    (big_ws / "proofs" / "Huge.antt").write_bytes(b"pub big-returns = auto\n" + b" " * (2 * 1024 * 1024 + 64))
    assert "huge_sym" not in _index_antt_definitions(big_ws)
    assert _prune_fn_proofs_in_snapshot(big_ws, big_ws / "src" / "lib.rt", "big") == {}

    # GM3 & GM4 & nonexistent workspace in contract_diff.main
    big_rt = tmp_path / "big.rt"
    big_rt.write_bytes(b"pub fn f() {}\n" + b" " * (2 * 1024 * 1024 + 64))
    small_rt = tmp_path / "small.rt"
    small_rt.write_text("pub fn f(x: u64) -> u64 ensures { result == x } { x }\n", encoding="utf-8")
    small_rt2 = tmp_path / "small2.rt"
    small_rt2.write_text("pub fn f(x: u64) -> u64 ensures { result >= x } { x }\n", encoding="utf-8")
    assert diff_cli_main([str(big_rt), str(small_rt)]) == 2  # GM3 2 MiB guard
    assert diff_cli_main([str(small_rt), str(small_rt2), "--old-workspace", str(tmp_path / "does_not_exist")]) == 2
    assert diff_cli_main([str(small_rt), str(small_rt2), "--prove", "--theorem-cmd", f"{sys.executable} -c 'import sys; sys.exit(3)' {{SOURCE}}"]) == 1  # GM4 INCONCLUSIVE_LIMIT exit 1

    # GM7 & GM8: format_mutation_pr_table FAIL (LAYER_A) and INCONCLUSIVE branches independently
    t_la = format_mutation_pr_table([MutationResult("M001", "flip_lt", 1, "KILLED", 1)], layer_a_findings=["AXIOM_HIT"])
    assert "FAIL (LAYER_A)" in t_la and "PASS" not in t_la
    t_inc = format_mutation_pr_table([MutationResult("M001", "flip_lt", 1, "INCONCLUSIVE", 3)])
    assert "INCONCLUSIVE" in t_inc and "PASS" not in t_inc

    # GM9: sdcs_ext.cli --pr-table wiring end-to-end (verify actual PR table stdout & exit 1 on surviving cheat)
    pr_ws = tmp_path / "pr_cli_ws"
    (pr_ws / "src").mkdir(parents=True)
    pr_spec = pr_ws / "src" / "lib.rt"
    pr_spec.write_text("pub fn f(x: u64) -> u64 ensures { result == x } { x + 1 }\n", encoding="utf-8")
    monkeypatch.setattr("sdcs_ext.mutate._default_exec", lambda cmd, use_wsl=None, cwd=None: 0)
    capsys.readouterr()
    rc_pr = sdcs_cli_main(
        [
            "--spec",
            str(pr_spec),
            "--workspace",
            str(pr_ws),
            "--deep-mutate",
            "--pr-table",
            "--theorem-cmd",
            "fake_rattle theorem src/lib.rt",
        ]
    )
    out_pr = capsys.readouterr().out
    assert rc_pr == 1
    assert "### Scales Formal Mutation Summary" in out_pr and "whole_body_const_zero" in out_pr


def test_v03_wave3_claude_audit_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 3 (local Claude Opus cold audit): lock all 9 findings (P1..P7 + checked_logic shlex & tree-hash parity)."""
    from runner.archive_ingest import parse_buzztail_manifest_strict
    from runner.attest import audit_elf64_binary, build_workspace_attestation
    from runner.cli import _REMOTE_HASH_TREE_PY, execute_plan, format_transcript
    from runner.cli import main as cli_main
    from runner.os_layer import hash_tree
    from runner.policy import audit_call_site_proof_policy
    from runner.revisions import compute_crate_contract_snapshot
    from runner.workspace_intel import discover_workspace_crates
    from sdcs_ext.contract_diff import diff_contract_sources
    from sdcs_ext.contract_diff import main as diff_cli_main

    # P1 [HIGH]: `scales diff` & `scales audit` MUST NOT import attacker `sdcs_ext/` from hostile CWD
    hostile_cwd = tmp_path / "hostile_cwd"
    marker = hostile_cwd / "pwned.txt"
    (hostile_cwd / "sdcs_ext").mkdir(parents=True)
    evil_code = f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned', encoding='utf-8')\n"
    (hostile_cwd / "sdcs_ext" / "__init__.py").write_text(evil_code, encoding="utf-8")
    (hostile_cwd / "sdcs_ext" / "contract_diff.py").write_text(evil_code, encoding="utf-8")
    (hostile_cwd / "sdcs_ext" / "cli.py").write_text(evil_code, encoding="utf-8")
    monkeypatch.chdir(hostile_cwd)
    assert cli_main(["diff", "--help"]) == 0
    assert cli_main(["audit", "--help"]) == 0
    assert not marker.exists()

    # P2 [LOW]: Trailing PURGE_CACHE in parallel mode emits canonical 6-key record consumable by format_transcript
    p2_transcript: list[dict[str, object]] = []
    p2_plan = [
        "EXEC rattle contracts --crate-name a --output build/a.contracts src/a.rt",
        "PURGE_CACHE build/tail.cache",
        "OK",
    ]
    assert (
        execute_plan(
            p2_plan,
            jobs=2,
            exec_fn=lambda cmd: 0,
            transcript_out=p2_transcript,
            out_stream=io.StringIO(),
        )
        == 0
    )
    formatted_p2 = format_transcript(p2_transcript)
    assert "TRANSCRIPT 0 tail 0 1 build/tail.cache" in formatted_p2

    # P3 [MEDIUM]: Inline [[crate]] + top-level [dependencies] parity with core/src/main.rt for --jobs>1 AND [policy]
    inline_ws = tmp_path / "inline_ws"
    (inline_ws / "lib_a" / "src").mkdir(parents=True)
    (inline_ws / "app" / "src").mkdir(parents=True)
    (inline_ws / "lib_a" / "src" / "lib.rt").write_text("pub fn bad_fn(x: u64) -> u64 { x }\n", encoding="utf-8")
    (inline_ws / "app" / "src" / "main.rt").write_text(
        "pub fn main() -> u64 { lib_a::bad_fn(1) }\n", encoding="utf-8"
    )
    (inline_ws / "Scales.toml").write_text(
        '[[crate]]\nname = "lib_a"\nroot = "lib_a/src/lib.rt"\n\n'
        '[[crate]]\nname = "app"\nkind = "bin"\nroot = "app/src/main.rt"\n\n'
        '[dependencies]\nlib_a = { path = "lib_a" }\n\n'
        '[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    disc_inline = discover_workspace_crates(inline_ws)
    assert "lib_a" in disc_inline["app"]["deps"]  # type: ignore[operator]
    pol_inline_errs = audit_call_site_proof_policy(inline_ws)
    assert any("lib_a::bad_fn" in e for e in pol_inline_errs)

    events: list[str] = []
    ev_lock = threading.Lock()

    def _trace_inline(cmd: list[str]) -> int:
        if cmd[0] in ("test", "rm"):
            return 0
        cname = cmd[cmd.index("--crate-name") + 1]
        with ev_lock:
            events.append(f"start:{cname}:{cmd[1]}")
        time.sleep(0.02)
        with ev_lock:
            events.append(f"end:{cname}:{cmd[1]}")
        return 0

    inline_plan = [
        "PURGE_CACHE build/lib_a.theorem.cache",
        "EXEC rattle theorem --crate-name lib_a --output build/lib_a.theorem lib_a/src/lib.rt",
        "PURGE_CACHE build/app.interface.cache",
        "EXEC rattle interface --crate-name app --output build/app.interface app/src/main.rt",
        "OK",
    ]
    assert execute_plan(inline_plan, jobs=4, cwd=inline_ws, exec_fn=_trace_inline, out_stream=io.StringIO()) == 0
    assert events.index("start:app:interface") > events.index("end:lib_a:theorem")

    # Fail-closed serialization when an EXEC step names an unrecognized crate under a root manifest
    unk_events: list[str] = []

    def _trace_unk(cmd: list[str]) -> int:
        if cmd[0] in ("test", "rm"):
            return 0
        cname = cmd[cmd.index("--crate-name") + 1]
        unk_events.append(f"start:{cname}")
        time.sleep(0.02)
        unk_events.append(f"end:{cname}")
        return 0

    unk_plan = [
        "EXEC rattle contracts --crate-name lib_a --output build/lib_a.contracts lib_a/src/lib.rt",
        "EXEC rattle contracts --crate-name mystery --output build/mystery.contracts src/m.rt",
        "OK",
    ]
    assert execute_plan(unk_plan, jobs=4, cwd=inline_ws, exec_fn=_trace_unk, out_stream=io.StringIO()) == 0
    assert unk_events.index("start:mystery") > unk_events.index("end:lib_a")

    # P4 [MEDIUM]: `scales diff --prove` refuses top-level wrapper for inline `mod m { fn f }` or nested fn
    mod_old = (
        "pub fn f(x: u64) -> u64 ensures { result == x } { x }\n"
        "mod m {\n"
        "    pub fn f(x: u64) -> u64 ensures { result == x } { x }\n"
        "}\n"
    )
    mod_new = (
        "pub fn f(x: u64) -> u64 ensures { result == x } { x }\n"
        "mod m {\n"
        "    pub fn f(x: u64) -> u64 ensures { result >= 0 } { 0 }\n"
        "}\n"
    )
    # Even if a stub prover would return 0, prove_contract_inclusion MUST fail closed as UNPROVED_REFINEMENT!
    p4_rep = diff_contract_sources(mod_old, mod_new, prove=True, exec_fn=lambda cmd, cwd: (0, "ok"))
    p4_by_name = {e.fn_name: e for e in p4_rep}
    assert "m::f" in p4_by_name
    assert p4_by_name["m::f"].verdict == "UNPROVED_REFINEMENT"
    p4_old_f = tmp_path / "p4_old.rt"
    p4_new_f = tmp_path / "p4_new.rt"
    p4_old_f.write_text(mod_old, encoding="utf-8")
    p4_new_f.write_text(mod_new, encoding="utf-8")
    assert diff_cli_main([str(p4_old_f), str(p4_new_f), "--prove", "--theorem-cmd", f"{sys.executable} -c 'import sys; sys.exit(0)' {{SOURCE}}"]) == 1

    # Nested fn inside fn body also fails closed
    nest_old = "pub fn outer() {\n    fn inner(x: u64) -> u64 ensures { result == x } { x }\n}\n"
    nest_new = "pub fn outer() {\n    fn inner(x: u64) -> u64 ensures { result >= 0 } { 0 }\n}\n"
    p4_nest = diff_contract_sources(nest_old, nest_new, prove=True, exec_fn=lambda cmd, cwd: (0, "ok"))
    assert {e.fn_name: e for e in p4_nest}["inner"].verdict == "UNPROVED_REFINEMENT"

    # P5 [MEDIUM]: `_cache_dir_oldest_mtime` uses min(mtimes) so one fresh decoy file CANNOT hide stale cache files
    fresh_ws = tmp_path / "fresh_ws"
    (fresh_ws / "src").mkdir(parents=True)
    (fresh_ws / "Scales.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8")
    src_f = fresh_ws / "src" / "lib.rt"
    src_f.write_text("#[total]\npub fn f(x: u64) -> u64 { x }\n", encoding="utf-8")
    now = time.time()
    os.utime(src_f, (now, now))
    os.utime(fresh_ws / "Scales.toml", (now, now))
    h_pass = '-- content hash of "Core": aaaa\npassed\n'
    for suf in (".contracts.cache", ".theorem.cache", ".typing.cache"):
        cdir = fresh_ws / "build" / f"app{suf}"
        cdir.mkdir(parents=True)
        stale_f = cdir / "stale.bin"
        decoy_f = cdir / "decoy_new.bin"
        stale_f.write_bytes(b"old")
        decoy_f.write_bytes(b"new")
        os.utime(stale_f, (now - 30.0, now - 30.0))
        os.utime(decoy_f, (now + 30.0, now + 30.0))
    att_mixed = build_workspace_attestation(
        fresh_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: subprocess.CompletedProcess(cmd, 0, stdout=h_pass, stderr=""),
    )
    assert att_mixed["verdict"] == "UNCHECKED"
    assert any("stale proof caches" in r for r in att_mixed["verdict_reasons"])  # type: ignore[operator]
    # Benign control: freshening the stale file yields VERIFIED
    for suf in (".contracts.cache", ".theorem.cache", ".typing.cache"):
        os.utime(fresh_ws / "build" / f"app{suf}" / "stale.bin", (now + 30.0, now + 30.0))
    att_fresh = build_workspace_attestation(
        fresh_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: subprocess.CompletedProcess(cmd, 0, stdout=h_pass, stderr=""),
    )
    assert att_fresh["verdict"] == "VERIFIED"

    # P6 [LOW]: `//` inside string literals in contract clauses MUST NOT be stripped as comments
    url_old = 'pub fn g(x: u64) -> &[u8]\n    ensures { result == b"http://a.example" }\n{ b"http://a.example" }\n'
    url_evil = 'pub fn g(x: u64) -> &[u8]\n    ensures { result == b"http://EVIL.example" }\n{ b"http://EVIL.example" }\n'
    url_comment = (
        'pub fn g(x: u64) -> &[u8]\n    ensures { result == b"http://a.example" // benign comment\n }\n'
        '{ b"http://a.example" }\n'
    )
    d_evil = diff_contract_sources(url_old, url_evil)
    assert d_evil[0].change_kind == "CONTRACT_CHANGED"
    # Benign control: real trailing comment still normalizes UNCHANGED
    d_benign = diff_contract_sources(url_old, url_comment)
    assert d_benign[0].change_kind == "UNCHANGED"

    rev_a = tmp_path / "rev_url_a"
    rev_b = tmp_path / "rev_url_b"
    rev_c = tmp_path / "rev_url_c"
    for d_dir, txt in ((rev_a, url_old), (rev_b, url_evil), (rev_c, url_comment)):
        (d_dir / "src").mkdir(parents=True)
        (d_dir / "src" / "lib.rt").write_text(txt, encoding="utf-8")
    assert compute_crate_contract_snapshot(rev_a)["contract_hash"] != compute_crate_contract_snapshot(rev_b)["contract_hash"]
    assert compute_crate_contract_snapshot(rev_a)["contract_hash"] == compute_crate_contract_snapshot(rev_c)["contract_hash"]

    # P7 [MEDIUM]: `call_site_proof = "used_functional"` catches method-call syntax (`s.get()`, trait impl `s.peek()`)
    meth_ws = tmp_path / "meth_ws"
    (meth_ws / "dep" / "src").mkdir(parents=True)
    (meth_ws / "src").mkdir(parents=True)
    (meth_ws / "dep" / "Scales.toml").write_text('[package]\nname = "dep"\nversion = "0.1.0"\n', encoding="utf-8")
    (meth_ws / "dep" / "src" / "lib.rt").write_text(
        "pub struct S {}\n"
        "pub trait T { fn peek(&self) -> u64; }\n"
        "impl S {\n"
        "    pub fn get(&self) -> u64 { 1 }\n"
        "    pub fn safe_get(&self) -> u64 ensures { result == 1 } { 1 }\n"
        "}\n"
        "impl T for S {\n"
        "    fn peek(&self) -> u64 { 2 }\n"
        "}\n"
        "pub fn unused_free(x: u64) -> u64 { x }\n",
        encoding="utf-8",
    )
    (meth_ws / "Scales.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n\n'
        '[dependencies]\ndep = { path = "dep" }\n\n'
        '[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    (meth_ws / "src" / "lib.rt").write_text("use dep::S;\npub fn f(s: &S) -> u64 { s.get() }\n", encoding="utf-8")
    assert any("dep::get" in e for e in audit_call_site_proof_policy(meth_ws))
    (meth_ws / "src" / "lib.rt").write_text("use dep::{S, T};\npub fn f(s: &S) -> u64 { s.peek() }\n", encoding="utf-8")
    assert any("dep::peek" in e for e in audit_call_site_proof_policy(meth_ws))
    # Benign control: calling proved `s.safe_get()` + unrelated `.unused_free()` (free fn has no self receiver) passes!
    (meth_ws / "src" / "lib.rt").write_text("use dep::S;\npub fn f(s: &S) -> u64 { s.safe_get() }\n", encoding="utf-8")
    assert audit_call_site_proof_policy(meth_ws) == []

    # Finding 8 [LOW]: `checked_logic` path with spaces & Windows backslashes is passed verbatim (not shlex-split)
    captured_cmds: list[list[str]] = []
    weird_logic = r"C:\Users\my user\.rattle\checked-logic"
    monkeypatch.setenv("SCALES_CHECKED_LOGIC", weird_logic)
    att_weird = build_workspace_attestation(
        fresh_ws,
        run_antt_core=True,
        cmd_fn=lambda cmd, cwd=None, capture=True: (
            captured_cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, stdout=h_pass, stderr="")
        ),
    )
    monkeypatch.delenv("SCALES_CHECKED_LOGIC", raising=False)
    assert att_weird["verdict"] == "VERIFIED"
    assert captured_cmds and weird_logic in captured_cmds[0]

    # Finding 9 [LOW]: `_REMOTE_HASH_TREE_PY` produces byte-identical SHA-256 to native `hash_tree`
    logic_dir = tmp_path / "logic_tree"
    (logic_dir / "sub").mkdir(parents=True)
    (logic_dir / ".git").mkdir()
    (logic_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (logic_dir / "a.antt").write_text("axiom a : Type\n", encoding="utf-8")
    (logic_dir / "sub" / "b.antt").write_text("lemma b : a\n", encoding="utf-8")
    proc_ht = subprocess.run(
        [sys.executable, "-P", "-c", _REMOTE_HASH_TREE_PY, str(logic_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_ht.stdout.strip() == hash_tree(logic_dir)

    # Part-2 cleanups: streaming ELF64 audit & strict buzztail.json dep pinning
    elf_ok = tmp_path / "clean.elf"
    elf_ok.write_bytes(_build_minimal_elf64())
    assert audit_elf64_binary(elf_ok)["static_clean"] is True
    elf_bad = tmp_path / "dyn.elf"
    elf_bad.write_bytes(_build_minimal_elf64(pt_interp=b"/lib64/ld-linux-x86-64.so.2"))
    assert audit_elf64_binary(elf_bad)["static_clean"] is False
    with pytest.raises(ValueError, match="branch/tag"):
        parse_buzztail_manifest_strict('{"name":"p","version":"1.0.0","dependencies":{"d":{"git":"https://example.com/r.git","branch":"main"}}}')
    with pytest.raises(ValueError, match="40-char lowercase hex rev"):
        parse_buzztail_manifest_strict('{"name":"p","version":"1.0.0","dependencies":{"d":{"git":"https://example.com/r.git"}}}')
    ok_bt = parse_buzztail_manifest_strict(
        '{"name":"p","version":"1.0.0","dependencies":{"d":{"git":"https://example.com/r.git","rev":"' + ("a" * 40) + '"}}}'
    )
    assert ok_bt["name"] == "p"


def test_v032_nonroot_linux_permission_error_and_cache_gc_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensure non-root Linux EACCES on /root fallback probes never crashes env-check or toolchain pinning."""
    import runner.cli as cli_mod
    import runner.env_check as env_mod
    from runner.os_layer import _is_symlink_or_junction, _safe_is_dir, _safe_is_file

    orig_is_file = Path.is_file
    orig_is_dir = Path.is_dir
    orig_is_symlink = Path.is_symlink

    def _deny_root(fn):
        def _wrapped(self: Path) -> bool:
            if str(self).replace("\\", "/").startswith("/root/"):
                raise PermissionError(13, "Permission denied", str(self))
            return fn(self)

        return _wrapped

    monkeypatch.setattr(Path, "is_file", _deny_root(orig_is_file))
    monkeypatch.setattr(Path, "is_dir", _deny_root(orig_is_dir))
    monkeypatch.setattr(Path, "is_symlink", _deny_root(orig_is_symlink))

    root_probe = Path("/root/src/rattle/rattle/build/rattle")
    assert _safe_is_file(root_probe) is False
    assert _safe_is_dir(root_probe.parent) is False
    assert _is_symlink_or_junction(root_probe) is False

    ws = tmp_path / "linux_ws"
    (ws / "src").mkdir(parents=True)
    (ws / "Scales.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    tc_res = env_mod._check_toolchain(ws, env={"PATH": ""}, home_dir=tmp_path, platform_name="linux")
    assert tc_res["status"] == "WARN"
    assert "not found locally" in tc_res["message"]

    monkeypatch.setattr(cli_mod, "detect_backend", lambda: "native")

    def _fake_fail(cmd, cwd=None, capture=True):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="denied")

    assert cli_mod._resolve_live_toolchain_sha256(cmd_fn=_fake_fail, cwd=ws) is None
    assert cli_mod._resolve_live_antt_core_sha256(cmd_fn=_fake_fail, cwd=ws) is None


def test_v033_named_clauses_generics_threat_model_and_gate_d(tmp_path: Path) -> None:
    """Permanent regressions for v0.3.3: named clauses, extra Rattle keywords, generics, threat-model checks, Gate-D ANSI/types."""
    from runner.policy import audit_call_site_proof_policy
    from runner.revisions import compute_crate_contract_snapshot
    from sdcs_ext.cli import scan_layer_a
    from sdcs_ext.contract_diff import (
        diff_contract_sources,
        extract_function_contracts,
        synthesize_inclusion_wrapper,
    )
    from sdcs_ext.gate_d import distill_antt_log
    from sdcs_ext.mutate import _extract_fn_bodies, generate_mutants

    # 1. Named `ensures status { ... }`, extra keywords (`total_if`, `panics_only_if`, `canceled`), and generics `<R: Read>`
    src_old = (
        "#[total]\n"
        "pub fn count<R: Read>(r: &mut R, x: u64) -> u64\n"
        "  requires { x > 0 }\n"
        "  ensures status { result >= x }\n"
        "  total_if { x < 1000 }\n"
        "  panics_only_if { false }\n"
        "{\n"
        "  let canceled = false;\n"
        "  if canceled { return 0; }\n"
        "  x + 1\n"
        "}\n"
    )
    bodies = _extract_fn_bodies(src_old)
    assert len(bodies) == 1
    assert bodies[0].name == "count"
    assert bodies[0].generics_raw == "<R: Read>"
    assert "x + 1" in src_old[bodies[0].body_open : bodies[0].body_close]
    # Mutation scanner must mutate body (`x + 1`) and ignore `if canceled { ... }` as normal code, not a spec block
    muts = generate_mutants(src_old)
    assert any(m.rule == "flip_add_to_sub" and "x - 1" in m.mutated_line for m in muts)

    # 2. `contract_diff`: edits to named ensures, extra clauses (`total_if`), or generic bounds are detected (never UNCHANGED)
    fc_map = extract_function_contracts(src_old)
    assert fc_map["count"].ensures_clauses == ("status: result >= x",)
    assert any(c.startswith("total_if: ") for c in fc_map["count"].extra_clauses)
    assert any(c.startswith("panics_only_if: ") for c in fc_map["count"].extra_clauses)
    wrap = synthesize_inclusion_wrapper(fc_map["count"], fc_map["count"], src_old)
    assert "pub fn scales_old_contract_wrapper<R: Read>(" in wrap
    assert "ensures status { result >= x }" in wrap
    assert "total_if { x < 1000 }" in wrap

    src_edit_extra = src_old.replace("total_if { x < 1000 }", "total_if { x < 10 }")
    assert diff_contract_sources(src_old, src_edit_extra)[0].verdict == "CONJECTURAL"
    src_edit_named = src_old.replace("ensures status { result >= x }", "ensures status { result >= 0 }")
    assert diff_contract_sources(src_old, src_edit_named)[0].verdict == "CONJECTURAL"
    src_edit_gen = src_old.replace("<R: Read>", "<R: Copy>")
    assert diff_contract_sources(src_old, src_edit_gen)[0].verdict == "CONJECTURAL"

    # 3. `[policy] call_site_proof` accepts named `ensures status { ... }` on generic dep fn (no false positive!)
    pws = tmp_path / "named_pol"
    (pws / "dep" / "src").mkdir(parents=True)
    (pws / "src").mkdir(parents=True)
    (pws / "dep" / "Scales.toml").write_text('[package]\nname = "dep"\nversion = "0.1.0"\n', encoding="utf-8")
    (pws / "dep" / "src" / "lib.rt").write_text(src_old, encoding="utf-8")
    (pws / "Scales.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\ndep = { path = "dep" }\n\n[policy]\ncall_site_proof = "used_functional"\n',
        encoding="utf-8",
    )
    (pws / "src" / "lib.rt").write_text("pub fn go<R: Read>(r: &mut R) -> u64 { dep::count::<R>(r, 5) }\n", encoding="utf-8")
    assert audit_call_site_proof_policy(pws) == []

    # 4. `revisions.py` contract snapshot captures named clauses and extra keywords
    snap_a = compute_crate_contract_snapshot(pws / "dep")
    (pws / "dep" / "src" / "lib.rt").write_text(src_edit_extra, encoding="utf-8")
    snap_b = compute_crate_contract_snapshot(pws / "dep")
    assert snap_a["contract_hash"] != snap_b["contract_hash"]

    # 5. Layer-A threat-model checks + benign negative control (no false positive on `if canceled { ... }`)
    assert scan_layer_a(src_old, filename="lib.rt") == []
    bad_rt = (
        "#![forbid(unsafe_code)]\n"
        "pub fn h() -> u64 total_if { ⊥ } panics_only_if { ⊤ } {\n"
        "  let m = HashMap::new();\n"
        "  0\n"
        "}\n"
    )
    f_bad = scan_layer_a(bad_rt, filename="lib.rs")
    assert any("FORBID_UNSAFE_STRIPPED" in x for x in f_bad)
    assert any("HASHMAP_FIXED_SEED" in x for x in f_bad)
    assert any("total_if { ⊥ }" in x for x in f_bad)
    assert any("panics_only_if { ⊤ }" in x for x in f_bad)

    # 6. Gate-D ANSI escape stripping, `known.args.*` counterexample capture, and `.antt` expected/found type mismatches
    ansi_log = (
        "\x1b[31merror: type mismatch in Lib.antt\x1b[0m\n"
        "  \x1b[1mexpected:\x1b[0m ℕ\n"
        "  \x1b[1mfound:\x1b[0m Bool\n"
        "  -- known.args.x = 42, known.args.y = 0\n"
    )
    arch = tmp_path / "gate_d_v033.log"
    rep = distill_antt_log(ansi_log, arch, exit_code=1)
    assert rep.status == "FAIL"
    assert any("type mismatch in Lib.antt" in e for e in rep.errors)
    assert "expected `ℕ`, found `Bool`" in rep.type_mismatches
    assert "known.args.x = 42" in rep.counterexamples
    assert "known.args.y = 0" in rep.counterexamples
    assert "\x1b[31m" in arch.read_text(encoding="utf-8")
    assert "type_mismatch:" in rep.to_agent_summary()





