"""Append-only `[[revisions]]` contract ledger in Scales.lock and out-of-band CODEOWNERS/CI governance templates.

Inspired by mamertofabian/maid-runner's human-authorized lockfile continuity model (clean-room Scales implementation).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import tempfile
import tomllib
from pathlib import Path

from runner.os_layer import (
    APP_NAME,
    SAFE_CRATE_RE,
    _is_symlink_or_junction,
    walk_workspace_files,
)
from runner.workspace_intel import (
    SHA64_RE,
    _attr_enables_rust_dialect,
    _attr_marks_unconfined,
    _read_bounded_text,
    _strip_and_inspect_rt_source,
    _strip_rt_comments_preserve_strings,
    compute_file_sha256,
    discover_workspace_crates,
)

GENESIS_PREV_SHA = "0" * 64
FN_HEADER_RE = re.compile(
    r"(?P<pub>\bpub(?:\s*\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*\bfn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)
CLAUSE_HEAD_RE = re.compile(
    r"\b(requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost)"
    r"(?:\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?))?\s*\{"
)
INNER_ATTR_RE = re.compile(r"#!\s*\[([^\]]+)\]")
OUTER_ATTR_RE = re.compile(r"#\s*\[([^\]]+)\]")


def _extract_attr_tags(attr_body: str) -> list[str]:
    tags: list[str] = []
    compact = re.sub(r"\s+", "", attr_body)
    if _attr_marks_unconfined(attr_body):
        tags.append("unconfined")
    if _attr_enables_rust_dialect(attr_body):
        tags.append("dialect(Rust)")
    if compact in ("total", "never_panics") or compact.endswith(("::total", "::never_panics")):
        tags.append(compact.split("::")[-1])
    elif compact.startswith("cfg_attr("):
        if re.search(r"(?:,|\s)(?:[A-Za-z0-9_:]+::)?total\b", attr_body):
            tags.append("total")
        if re.search(r"(?:,|\s)(?:[A-Za-z0-9_:]+::)?never_panics\b", attr_body):
            tags.append("never_panics")
    return tags


def _find_fn_attr_start(cleaned: str, header_start: int) -> int:
    """Walk backward from a function header stopping at the nearest `;`, `{`, or `}` so preceding items never bleed attributes."""
    i = header_start - 1
    while i >= 0:
        if cleaned[i] in ";{}":
            return i + 1
        i -= 1
    return 0


def _skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    n = len(text)
    depth = 1
    pos += 1
    while pos < n and depth > 0:
        if open_ch == "<" and text[pos] == "-" and pos + 1 < n and text[pos + 1] == ">":
            pos += 2
            continue
        if text[pos] == open_ch:
            depth += 1
        elif text[pos] == close_ch:
            depth -= 1
        pos += 1
    return pos


def _extract_rt_clauses_from_text(text: str) -> list[str]:
    """Extract outer/inner security attributes, visibility scope, generics, where-bounds, and signature-bound contract clauses."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned, _ = _strip_and_inspect_rt_source(norm, source_label="<revisions>")
    clauses: list[str] = []
    n = len(cleaned)

    # Record file-level inner attributes (#![total], #![never_panics], #![dialect(Rust)], #![unconfined], cfg_attr)
    for am in INNER_ATTR_RE.finditer(cleaned):
        for tag in _extract_attr_tags(am.group(1)):
            clauses.append(f"#![{tag}]")

    for m in FN_HEADER_RE.finditer(cleaned):
        fn_name = m.group("name")
        raw_pub = m.group("pub") or ""
        vis = (re.sub(r"\s+", "", raw_pub) + " ") if raw_pub.strip() else ""
        attr_start = _find_fn_attr_start(cleaned, m.start())
        attr_gap = cleaned[attr_start : m.start()]
        outer_tags: set[str] = set()
        for oam in OUTER_ATTR_RE.finditer(attr_gap):
            outer_tags.update(_extract_attr_tags(oam.group(1)))
        attr_prefix = "".join(f"#[{t}]" for t in sorted(outer_tags))

        pos = m.end()
        while pos < n and cleaned[pos].isspace():
            pos += 1
        gen_norm = ""
        if pos < n and cleaned[pos] == "<":
            g_end = _skip_balanced(cleaned, pos, "<", ">")
            gen_norm = re.sub(r"\s+", " ", _strip_rt_comments_preserve_strings(norm[pos:g_end]).strip())
            pos = g_end
            while pos < n and cleaned[pos].isspace():
                pos += 1
        if pos >= n or cleaned[pos] != "(":
            continue
        p_end = _skip_balanced(cleaned, pos, "(", ")")
        params_norm = re.sub(r"\s+", " ", _strip_rt_comments_preserve_strings(norm[pos + 1 : p_end - 1]).strip())
        pos = p_end
        while pos < n and cleaned[pos].isspace():
            pos += 1
        ret_norm = "()"
        if pos + 1 < n and cleaned[pos : pos + 2] == "->":
            pos += 2
            while pos < n and cleaned[pos].isspace():
                pos += 1
            ret_start = pos
            bdepth = 0
            while pos < n:
                ch = cleaned[pos]
                if ch in "(<[":
                    bdepth += 1
                elif ch in ")>]":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0:
                    if ch in ("{", ";"):
                        break
                    prev_ok = pos == 0 or not (cleaned[pos - 1].isalnum() or cleaned[pos - 1] == "_")
                    if prev_ok and re.match(r"(?:requires|ensures|always|spec|total_if|panics_only_if|canceled|ghost|where)\b", cleaned[pos:]):
                        break
                pos += 1
            ret_norm = re.sub(r"\s+", " ", _strip_rt_comments_preserve_strings(norm[ret_start:pos]).strip()) or "()"

        where_parts: list[str] = []
        fn_clause_bodies: list[tuple[str, str]] = []
        while pos < n:
            while pos < n and cleaned[pos].isspace():
                pos += 1
            if pos >= n or cleaned[pos] in (";", "{"):
                break
            prev_ok = pos == 0 or not (cleaned[pos - 1].isalnum() or cleaned[pos - 1] == "_")
            if prev_ok and re.match(r"where\b", cleaned[pos:]):
                w_start = pos
                pos += 5
                wdepth = 0
                while pos < n:
                    wch = cleaned[pos]
                    if wch in "(<[":
                        wdepth += 1
                    elif wch in ")>]":
                        wdepth = max(0, wdepth - 1)
                    elif wdepth == 0:
                        if wch in ("{", ";"):
                            break
                        wprev = not (cleaned[pos - 1].isalnum() or cleaned[pos - 1] == "_")
                        if wprev and CLAUSE_HEAD_RE.match(cleaned, pos):
                            break
                    pos += 1
                where_parts.append(re.sub(r"\s+", " ", _strip_rt_comments_preserve_strings(norm[w_start:pos]).strip()))
                continue
            cm = CLAUSE_HEAD_RE.match(cleaned, pos)
            if cm:
                kind = cm.group(1)
                qual = re.sub(r"\s+", " ", (cm.group(2) or "").strip())
                b_open = cm.end() - 1
                k = _skip_balanced(cleaned, b_open, "{", "}")
                raw_body = _strip_rt_comments_preserve_strings(norm[b_open + 1 : k - 1])
                norm_body = re.sub(r"\s+", " ", raw_body.strip())
                label = f"{kind} {qual}".strip()
                fn_clause_bodies.append((label, norm_body))
                pos = k
                continue
            pos += 1

        where_suffix = (" " + " ".join(where_parts)) if where_parts else ""
        sig_prefix = f"{attr_prefix}{vis}fn {fn_name}{gen_norm}({params_norm})->{ret_norm}{where_suffix}"
        if fn_clause_bodies:
            for label, norm_body in fn_clause_bodies:
                clauses.append(f"{sig_prefix}:{label} {{ {norm_body} }}")
        elif vis or outer_tags:
            clauses.append(f"{sig_prefix}:(no-clauses)")
    return clauses


def compute_crate_contract_snapshot(crate_dir: Path) -> dict[str, object]:
    """Compute canonical function-scoped clause list and SHA-256 over .rt/.rs contracts, specs/*.antt, and proofs/Impls.antt."""
    if _is_symlink_or_junction(crate_dir) or not crate_dir.is_dir():
        raise ValueError(f"{APP_NAME}: invalid crate directory for contract snapshot: {crate_dir}")
    clauses: list[str] = []
    h = hashlib.sha256()
    for rel, path in walk_workspace_files(crate_dir):
        if _is_symlink_or_junction(path):
            raise ValueError(f"{APP_NAME}: refusing symlink file during contract snapshot: {rel}")
        suf = path.suffix.lower()
        if suf in (".rt", ".rs"):
            text = _read_bounded_text(path)
            for cl in _extract_rt_clauses_from_text(text):
                entry = f"{rel}:{cl}"
                clauses.append(entry)
                eb = entry.encode("utf-8")
                h.update(f"C:{len(eb)}:".encode("ascii") + eb + b"\n")
        elif suf == ".antt" and ("/specs/" in f"/{rel}" or rel.startswith("specs/") or path.name == "Impls.antt"):
            text = _read_bounded_text(path).replace("\r\n", "\n").replace("\r", "\n")
            norm_lines = [
                re.sub(r"\s+", " ", ln.strip())
                for ln in text.split("\n")
                if ln.strip() and not ln.strip().startswith("--")
            ]
            payload = "\n".join(norm_lines)
            pb = payload.encode("utf-8")
            rb = rel.encode("utf-8")
            h.update(f"S:{len(rb)}:".encode("ascii") + rb + f":{len(pb)}:".encode("ascii") + pb + b"\n")
            clauses.append(f"{rel}:sha256={hashlib.sha256(pb).hexdigest()[:16]}")
    return {
        "contract_hash": h.hexdigest(),
        "clauses": clauses,
    }


def compute_clause_delta(prior_clauses: list[str], new_clauses: list[str]) -> list[str]:
    """Compute a deterministic sorted ContractDelta list of removed (`- `) and added (`+ `) clauses."""
    prior_set = set(prior_clauses)
    new_set = set(new_clauses)
    removed = [f"- {c}" for c in sorted(prior_set - new_set)]
    added = [f"+ {c}" for c in sorted(new_set - prior_set)]
    return removed + added


def compute_revision_entry_sha256(entry: dict[str, object], prev_entry_sha256: str) -> str:
    """Compute tamper-evident hash chain digest for a [[revisions]] entry (binding clauses_snapshot as well)."""
    canonical = json.dumps(
        {
            "seq": int(entry["seq"]),  # type: ignore[arg-type]
            "timestamp_utc": str(entry["timestamp_utc"]),
            "crate": str(entry["crate"]),
            "prior_contract_hash": str(entry["prior_contract_hash"]),
            "new_contract_hash": str(entry["new_contract_hash"]),
            "clause_delta": [str(x) for x in list(entry.get("clause_delta", []))],  # type: ignore[arg-type]
            "clauses_snapshot": [str(x) for x in list(entry.get("clauses_snapshot", []))],  # type: ignore[arg-type]
            "reason": str(entry["reason"]),
            "audit_receipt_sha256": str(entry.get("audit_receipt_sha256", "")),
            "prev_entry_sha256": prev_entry_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_revisions_ledger(lock_path: Path, workspace_dir: Path | None = None) -> list[str]:
    """Verify append-only [[revisions]] hash-chain continuity, per-crate prior_contract_hash linkage, and optional live contract match."""
    if _is_symlink_or_junction(lock_path):
        return [f"{APP_NAME}: refusing symlink lockfile during revision check: {lock_path}"]
    if not lock_path.exists():
        return []
    if not lock_path.is_file():
        return [f"{APP_NAME}: lockfile is not a regular file: {lock_path}"]
    try:
        data = tomllib.loads(_read_bounded_text(lock_path))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return [f"{APP_NAME}: malformed Scales.lock during revision check ({exc})"]

    revisions = data.get("revisions")
    if revisions is None:
        return []
    if not isinstance(revisions, list):
        return [f"{APP_NAME}: malformed [[revisions]] ledger in Scales.lock (expected array of tables)"]

    errors: list[str] = []
    expected_prev = GENESIS_PREV_SHA
    last_crate_hash: dict[str, str] = {}

    for idx, entry in enumerate(revisions, start=1):
        if not isinstance(entry, dict):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} is not a table")
            continue
        entry_ok = True
        seq = entry.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != idx:
            errors.append(f"{APP_NAME}: [[revisions]] non-monotonic seq at entry #{idx}: expected {idx}, got {seq!r}")
            entry_ok = False
        ts = entry.get("timestamp_utc")
        if not isinstance(ts, str) or not ts.strip():
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} missing string timestamp_utc")
            entry_ok = False
        cname = entry.get("crate")
        if not isinstance(cname, str) or not SAFE_CRATE_RE.match(cname):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} has invalid crate name {cname!r}")
            cname_s = ""
            entry_ok = False
        else:
            cname_s = cname
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} requires a non-empty human --reason")
            entry_ok = False
        prior_h = entry.get("prior_contract_hash")
        new_h = entry.get("new_contract_hash")
        if not isinstance(new_h, str) or not SHA64_RE.match(new_h):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} has invalid new_contract_hash {new_h!r}")
            entry_ok = False
        if not isinstance(prior_h, str) or (prior_h != "genesis" and not SHA64_RE.match(prior_h)):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} has invalid prior_contract_hash {prior_h!r}")
            entry_ok = False
        elif cname_s:
            expected_prior = last_crate_hash.get(cname_s, "genesis")
            if prior_h != expected_prior:
                errors.append(
                    f"{APP_NAME}: [[revisions]] entry #{idx} breaks contract continuity for crate {cname_s!r}: "
                    f"expected prior_contract_hash={expected_prior}, got {prior_h}"
                )
            if isinstance(new_h, str) and SHA64_RE.match(new_h):
                last_crate_hash[cname_s] = new_h

        prev_sha = entry.get("prev_entry_sha256")
        if not isinstance(prev_sha, str) or prev_sha != expected_prev:
            errors.append(
                f"{APP_NAME}: [[revisions]] hash-chain break at entry #{idx}: "
                f"expected prev_entry_sha256={expected_prev}, got {prev_sha!r}"
            )
            entry_ok = False
        entry_sha = entry.get("entry_sha256")
        if not isinstance(entry_sha, str) or not SHA64_RE.match(entry_sha):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} missing valid 64-hex entry_sha256")
            continue
        delta = entry.get("clause_delta", [])
        if not isinstance(delta, list) or not all(isinstance(x, str) for x in delta):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} has malformed clause_delta")
            continue
        snap_clauses = entry.get("clauses_snapshot", [])
        if not isinstance(snap_clauses, list) or not all(isinstance(x, str) for x in snap_clauses):
            errors.append(f"{APP_NAME}: [[revisions]] entry #{idx} has malformed clauses_snapshot")
            continue
        if not entry_ok:
            expected_prev = entry_sha
            continue
        recomputed = compute_revision_entry_sha256(entry, prev_sha)
        if recomputed != entry_sha:
            errors.append(
                f"{APP_NAME}: [[revisions]] tamper detected at entry #{idx}: "
                f"stored entry_sha256={entry_sha} != recomputed {recomputed}"
            )
        expected_prev = entry_sha

    # Live contract continuity check: fail closed if a crate's live contract drifted without an explicit `scales revise`
    if workspace_dir is not None and last_crate_hash and workspace_dir.is_dir():
        discovered = discover_workspace_crates(workspace_dir)
        for cname_s, pinned_hash in sorted(last_crate_hash.items()):
            info = discovered.get(cname_s)
            if info is None or not isinstance(info.get("dir"), Path):
                errors.append(
                    f"{APP_NAME}: [[revisions]] tracks crate {cname_s!r}, but crate was not found in workspace"
                )
                continue
            try:
                live_snap = compute_crate_contract_snapshot(info["dir"])  # type: ignore[arg-type]
            except (OSError, ValueError) as exc:
                errors.append(f"{APP_NAME}: failed to compute live contract snapshot for {cname_s!r}: {exc}")
                continue
            live_hash = str(live_snap["contract_hash"])
            if live_hash != pinned_hash:
                errors.append(
                    f"{APP_NAME}: unrecorded contract drift in crate {cname_s!r}: "
                    f"live contract_hash={live_hash} != locked [[revisions]] hash={pinned_hash} "
                    f"(run `scales revise --crate {cname_s} --reason ...` to record authorized change)"
                )
    return errors


def _toml_str(val: str) -> str:
    # Escape control chars including DEL (U+007F) which TOML forbids unescaped in basic strings
    s = json.dumps(val, ensure_ascii=False)
    return s.replace("\x7f", "\\u007f")


def append_revision_to_lockfile(
    lock_path: Path,
    crate_name: str,
    crate_dir: Path,
    reason: str,
    *,
    audit_receipt_path: Path | None = None,
    clause_delta: list[str] | None = None,
    timestamp_utc: str | None = None,
) -> dict[str, object]:
    """Verify existing [[revisions]] chain, compute ContractDelta, validate TOML, and atomically append to Scales.lock."""
    if not SAFE_CRATE_RE.match(crate_name):
        raise ValueError(f"{APP_NAME}: invalid crate name for revision: {crate_name!r}")
    if not reason or not reason.strip():
        raise ValueError(f"{APP_NAME}: scales revise requires a non-empty --reason")
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in reason):
        raise ValueError(f"{APP_NAME}: --reason contains disallowed ASCII control characters")
    if _is_symlink_or_junction(lock_path):
        raise ValueError(f"{APP_NAME}: refusing symlink lockfile: {lock_path}")

    existing_text = ""
    existing_revisions: list[dict[str, object]] = []
    if lock_path.exists():
        errs = verify_revisions_ledger(lock_path)
        if errs:
            raise ValueError("; ".join(errs))
        existing_text = _read_bounded_text(lock_path)
        parsed = tomllib.loads(existing_text)
        raw_revs = parsed.get("revisions")
        if isinstance(raw_revs, list):
            existing_revisions = [dict(r) for r in raw_revs if isinstance(r, dict)]

    snap = compute_crate_contract_snapshot(crate_dir)
    new_hash = str(snap["contract_hash"])
    new_clauses: list[str] = [str(c) for c in list(snap["clauses"])]  # type: ignore[arg-type]
    seq = len(existing_revisions) + 1
    prev_entry_sha = str(existing_revisions[-1]["entry_sha256"]) if existing_revisions else GENESIS_PREV_SHA
    prior_contract_hash = "genesis"
    prior_clauses: list[str] = []
    for r in reversed(existing_revisions):
        if r.get("crate") == crate_name and isinstance(r.get("new_contract_hash"), str):
            prior_contract_hash = str(r["new_contract_hash"])
            if isinstance(r.get("clauses_snapshot"), list):
                prior_clauses = [str(x) for x in r["clauses_snapshot"]]
            break

    receipt_sha = ""
    if audit_receipt_path is not None:
        if _is_symlink_or_junction(audit_receipt_path) or not audit_receipt_path.is_file():
            raise ValueError(f"{APP_NAME}: invalid or symlinked --audit-receipt file: {audit_receipt_path}")
        receipt_sha = compute_file_sha256(audit_receipt_path)

    ts = timestamp_utc or datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    delta_list = list(clause_delta) if clause_delta is not None else compute_clause_delta(prior_clauses, new_clauses)

    entry: dict[str, object] = {
        "seq": seq,
        "timestamp_utc": ts,
        "crate": crate_name,
        "prior_contract_hash": prior_contract_hash,
        "new_contract_hash": new_hash,
        "clause_delta": delta_list,
        "clauses_snapshot": new_clauses,
        "reason": reason.strip(),
        "audit_receipt_sha256": receipt_sha,
        "prev_entry_sha256": prev_entry_sha,
    }
    entry["entry_sha256"] = compute_revision_entry_sha256(entry, prev_entry_sha)

    delta_toml = ", ".join(_toml_str(item) for item in delta_list)
    snap_toml = ", ".join(_toml_str(item) for item in new_clauses)
    block = (
        "\n[[revisions]]\n"
        f"seq = {seq}\n"
        f"timestamp_utc = {_toml_str(ts)}\n"
        f"crate = {_toml_str(crate_name)}\n"
        f"prior_contract_hash = {_toml_str(prior_contract_hash)}\n"
        f"new_contract_hash = {_toml_str(new_hash)}\n"
        f"clause_delta = [{delta_toml}]\n"
        f"clauses_snapshot = [{snap_toml}]\n"
        f"reason = {_toml_str(reason.strip())}\n"
        f"audit_receipt_sha256 = {_toml_str(receipt_sha)}\n"
        f"prev_entry_sha256 = {_toml_str(prev_entry_sha)}\n"
        f"entry_sha256 = {_toml_str(str(entry['entry_sha256']))}\n"
    )
    new_content = (existing_text.rstrip("\n") + "\n" if existing_text.strip() else "") + block.lstrip("\n")
    # Re-parse with tomllib BEFORE atomic publish so malformed TOML can never brick Scales.lock
    try:
        tomllib.loads(new_content)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{APP_NAME}: refusing to write invalid Scales.lock TOML: {exc}") from exc

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".scales_lock_", dir=lock_path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new_content)
        os.replace(tmp_name, lock_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return entry


def generate_governance_templates(owner_handle: str = "@security-reviewers") -> dict[str, str]:
    """Return out-of-band CODEOWNERS and GitHub Actions contract-revision CI gate templates."""
    owner = owner_handle.strip() or "@security-reviewers"
    codeowners = (
        "# Scales Contract & Specification Governance Boundary\n"
        "# Human approval required whenever locked contracts, manifests, sources, specs, or soundness scope change.\n"
        f"/Scales.lock {owner}\n"
        f"**/Scales.toml {owner}\n"
        f"/SOUNDNESS.md {owner}\n"
        f"**/*.rt {owner}\n"
        f"**/*.rs {owner}\n"
        f"**/specs/*.antt {owner}\n"
        f"**/proofs/Impls.antt {owner}\n"
    )
    ci_workflow = (
        "name: Scales Contract & Proof Gate\n"
        "on: [pull_request]\n"
        "jobs:\n"
        "  scales-gate:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - name: Verify Scales security gates, locked revisions, and offline status\n"
        "        run: |\n"
        "          scales verify-gates\n"
        "          scales check --locked\n"
        "          scales status --json\n"
        "          # On Rattle-enabled runners with proof caches, enforce dual-kernel attestation:\n"
        "          # scales attest --run-kernel --strict --json\n"
    )
    return {
        ".github/CODEOWNERS": codeowners,
        ".github/workflows/scales-contract-guard.yml": ci_workflow,
    }
