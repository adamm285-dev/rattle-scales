"""Minimal CLI for sdcs_ext (scales audit): offline Cold-Audit Packet by default."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sdcs_ext.red_audit import (
    build_cold_audit_packet,
    format_cold_audit_markdown,
    run_ci_endpoint_audit,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scales audit")
    parser.add_argument("--profile", choices=["general", "defi"], default="general")
    parser.add_argument("--agent", action="store_true", help="Emit offline Cold-Audit Packet Markdown")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit offline Cold-Audit Packet JSON")
    parser.add_argument("--ci-endpoint", default="", help="Optional headless CI OpenAI-compatible URL")
    parser.add_argument("--model", default="gemma4-26b:latest")
    parser.add_argument("--spec", type=Path, help="Path to .rt or .antt file to audit")
    args = parser.parse_args(argv)
    if not args.spec or not args.spec.exists():
        print("scales audit: provide --spec <path>")
        return 2
    packet = build_cold_audit_packet(args.spec.read_text(encoding="utf-8"), profile=args.profile)
    if args.ci_endpoint:
        print(run_ci_endpoint_audit(packet, ci_endpoint=args.ci_endpoint, model=args.model))
        return 0
    if args.as_json:
        print(json.dumps(packet, indent=2))
    else:
        print(format_cold_audit_markdown(packet))
    return 0
