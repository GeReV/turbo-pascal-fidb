# Rebuilding the release

`scripts/build` rebuilds all 19 release files from Turbo Pascal installs you provide: five
FidDbs, and a `.gdt` and a `.prototypes.json` file per version.
Borland's files are not in this repository.

## Requirements

- **Seven Turbo Pascal installs**, one per version. Each is a directory holding `TPC.EXE`,
  `TURBO.TPL` and the units' interface files as shipped. Give each as `--tp SLUG=DIR`. The slugs
  are `40`, `50`, `55`, `60-1990`, `60-1991`, `70` and `701`; the default directory is
  `local/tp/SLUG`.
- **For 4.0, the 12-16-1987 release**, with `GRAPH.TPU` and `TPMAP.EXE` in the same
  directory. TPC 4.0 writes no map itself: the build compiles with `/$T+` and turns the `.TPM`
  file into a map with `TPMAP`.
- **The Borland Pascal 7.0 RTL source tree**, holding `SYSTEM.PAS` and the RTL `.ASM` files.
  Give it as `--rtl-src DIR`.
- **The 7.01 RTL source tree**, given separately as `--rtl-src-701 DIR`.
- **Ghidra 12.3**, at `local/toolchain/ghidra` or set in `TPFIDB_GHIDRA`.
- **DOSBox-X**, at `local/toolchain/dosbox-x/dosbox-x` or set in `TPFIDB_DOSBOX`.
  `scripts/install-toolchain` copies both tools into `local/toolchain/`.
- **`ndisasm` and `uv`** on `PATH`.

## Running it

```bash
timeout 8h scripts/build --tp 40=DIR --tp 50=DIR --tp 55=DIR --tp 60-1990=DIR \
    --tp 60-1991=DIR --tp 70=DIR --tp 701=DIR --rtl-src DIR --rtl-src-701 DIR
```

- **What it does:** it compiles the probe programs in `probes/` under DOSBox-X and names their
  functions. Then it imports them into a Ghidra project and builds the five FidDbs and the
  prototype files.
- **Where things go:** output goes to `dist/rebuild/` (set with `--out`), and work files go to
  `local/build-public/` (set with `--work`).
- **Reruns resume.** `--steps probes,import,hashes,fidb,protos` runs a subset of the steps, and
  `--help` explains every step and refusal.
- **Ghidra preferences:** no Ghidra preference may register a user FidDb while the build runs.
  `scripts/ghidra-headless --check-prefs` checks this.

## Checking a rebuild against `fidb/`

The rebuilt files match `fidb/` in content, not in bytes. A FidDb file is a Ghidra database,
and the `.gdt` and sidecar record the sha256 of the FidDbs they are paired with.

To compare two FidDbs, list both with `ListFidDb.java` and compare the listings. A listing
shows every library, and every function with its name, offset and size:

```bash
mkdir -p "$TMPDIR/list"
scripts/ghidra-headless "$TMPDIR/list" p -noanalysis -deleteProject -scriptPath ghidra_scripts \
    -preScript ListFidDb.java fidb/turbo-pascal-real-mode.fidb
```

- **`.gdt` files:** compare them with `BuildTpGdt.java --list FILE`.
- **Sidecars:** compare the JSON without its `fidbs` and `table_sha256` fields.

## Tests

Run the tests with `uv run pytest`. Some tests need the local Borland installs or earlier
builds, and skip without them. `-m ghidra` runs the tests that need Ghidra.
