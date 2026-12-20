# `runner/` (Thin Host Process Runner)

Thin host OS wrapper (`runner/cli.py` + `runner/os_layer.py`) handling the OS operations Rattle's `std` cannot currently execute (`os::linux` lacks `fork`/`execve`).

## Implemented Responsibilities

- Backend routing across native Linux, Windows <-> WSL2 (`rattle-ubuntu`), and Docker (`SCALES_BACKEND=native|wsl|docker`)
- Hardened offline content-addressed git store (`scales fetch` / `scales vendor`, `https://`-only, 40-char SHA pinned, length-framed `hash_tree`, hooks disabled)
- Bounded workspace wire serialization into `scales_cli` (`BEGIN FILES`, `Scales.toml`, `Scales.lock`, `SPEC`)
- Validated `PURGE_CACHE` + `EXEC` plan execution, fail-closed `OK` sentinel check, memory-budget guard (`--max-mem-gb`), post-run `MODE verify-transcript` round-trip, and `scales prove --strict-core` (`antt-core --kernel both`)
- Crate scaffolding (`scales new <name> [--bin] [--force]`) and guarded cache cleanup (`scales cache gc`)
