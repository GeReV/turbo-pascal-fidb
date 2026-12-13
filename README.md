# tp-fidb

Ghidra Function ID databases for the Borland Turbo Pascal runtime and units. When you analyse a
real-mode DOS program written in Turbo Pascal, Ghidra names its library functions
(`System.WriteStr`, `Crt.ClrScr`, `Dos.Intr`, ...) on its own, so the program's own code
stands out. Optional companion files add the routines' prototypes.

Covered: Turbo Pascal 5.0, 5.5, 6.0 (the 10-23-1990 and 6-11-1991 releases), 7.0 and 7.01,
real-mode programs.

Versions: this is release r10, built with Ghidra 12.3.

## The files in `fidb/`

| file | holds |
|---|---|
| `turbo-pascal-real-mode.fidb` | all six versions (2959 functions) |
| `turbo-pascal-5-real-mode.fidb` | 5.0 and 5.5 (758) |
| `turbo-pascal-6.0-real-mode.fidb` | both 6.0 releases (991) |
| `turbo-pascal-7-real-mode.fidb` | 7.0 and 7.01 (1210) |
| `turbo-pascal-<V>-real-mode.gdt` | prototypes as a Ghidra data type archive, one per version |
| `turbo-pascal-<V>-real-mode.prototypes.json` | the full prototype set for `ApplyTpPrototypes.java`, one per version |

`<V>` is one of `5.0`, `5.5`, `6.0-1990`, `6.0-1991`, `7.0`, `7.01`. A `.gdt` and a sidecar
are paired with the combined file and their version's family file. Use the files of one release
together.

## Use the databases in Ghidra

The commands below use `scripts/ghidra-headless`, a thin wrapper around Ghidra's
`analyzeHeadless`. Point it at your Ghidra with `TPFIDB_GHIDRA=/path/to/ghidra`, or call
`analyzeHeadless` yourself with the same arguments. Run them from the repository root, because
`-scriptPath ghidra_scripts` is relative. Headless Ghidra exits 0 even when a script fails, so
judge each run by the `OK` line its script logs.

1. **Import the program with `MzLastPage`.** Ghidra's MZ loader drops the last 512-byte page of
   a file whose header says 0 bytes are used in the last page. DOS reads that 0 as a full page.
   Any Turbo Pascal EXE whose size is a multiple of 512 loses that code, and Function ID cannot
   match what is not loaded. `MzLastPage.java` loads the page and applies its relocations:

   ```bash
   scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -import TARGET.EXE \
       -processor "x86:LE:16:Real Mode" -scriptPath ghidra_scripts \
       -preScript MzLastPage.java TARGET.EXE "$TMPDIR/mz-ledger.csv"
   ```

   The log must contain `MZLASTPAGE OK`. A file that does not need it is left unchanged.

2. **Create the stored-pointer routines (recommended).** Some runtime routines are never
   called. The runtime only stores their far pointer: the text-file driver procedures, Crt's
   driver, HeapError, and the interrupt handlers it installs. Auto-analysis makes no function
   there, so Function ID cannot name them. `CreateTpStoredTargets.java` finds them in the
   bytes, asks Function ID, and keeps only the functions it names:

   ```bash
   scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
       -scriptPath ghidra_scripts \
       -postScript CreateTpStoredTargets.java --fidb fidb/turbo-pascal-real-mode.fidb
   ```

   The log must contain `CREATETPSTOREDTARGETS OK`. `--dry-run` lists candidates only;
   `--undo` removes what it created. The script header gives every rule.

3. **Attach a database.** In the CodeBrowser choose Tools > Function ID > Attach existing
   FidDb..., then pick `fidb/turbo-pascal-real-mode.fidb`, or the family file when you know the
   version (see "Which version does my program use"). Check that it is ticked under Tools >
   Function ID > Choose active FidDbs....

4. **Run Function ID.** Use Analysis > One Shot > Function ID, or re-run auto-analysis with the
   Function ID analyzer on. Matches are labelled `Unit.Name`.

## Apply the prototypes

This step is optional. Run it after Function ID, with the files of the program's version.

- **The sidecar has every reviewed prototype, at its exact register and stack storage.** Run
  `ApplyTpPrototypes.java` with the project closed in the GUI:

  ```bash
  scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
      -scriptPath ghidra_scripts \
      -postScript ApplyTpPrototypes.java fidb/turbo-pascal-7.0-real-mode.prototypes.json \
      LEDGER.csv [SOURCETYPE]
  ```

  - **How it applies:**
    - The script matches functions by their full `Unit.Name` and installs the conventions the
      routines need.
    - It writes LEDGER, which must not exist yet.
    - Everything happens in one transaction, so any failure rolls everything back.
    - SOURCETYPE is `AI` (the default), `IMPORTED`, `USER_DEFINED` or `ANALYSIS`.
  - **Derived names:** it also names the routines that no call reaches, from the routine that
    installs them (interrupt handlers, HeapFailure, Crt.CtrlBreak, FileClose, Crt.CrtReturn).
    It tags them `TP_DERIVED`.
  - The log must contain `APPLYTPPROTOTYPES OK`. `--list SIDECAR.json` lists the contents
    without changing anything.
- **The `.gdt` holds only what Ghidra's stock 16-bit conventions can express.**
  - In the Data Type Manager, open it with Open File Archive..., then right-click it and choose
    Apply Function Data Types.
  - The definitions are in `/TP-RTL/<version>/<Unit>/<Name>`.
  - Ghidra's apply matches only the part of a name after its last `.`. A base name that two
    units share (Graph/Graph3 `Arc` and `Circle`, Drivers/Graph3 `ClearScreen`) is left out of
    the `.gdt`; use the sidecar for those.

## Which version does my program use

The runtime embeds a Borland copyright notice and the text `Runtime error `. The year range in
the notice tells the release, as measured on this project's probe programs, one build per
version:

| notice in the EXE | version | database |
|---|---|---|
| `Runtime error ` but no Borland notice | 5.0 or 5.5 | `turbo-pascal-5-real-mode.fidb` |
| `Portions Copyright (c) 1983,90 Borland` | 6.0 (10-23-1990) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,91 Borland` | 6.0 (6-11-1991) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,92 Borland` | 7.0 or 7.01 | `turbo-pascal-7-real-mode.fidb` |

Each family file holds both versions the notice cannot tell apart. When in doubt, attach the
combined file.

## Accuracy

The measure is Borland's own demo programs as shipped with each version (BGIDEMO, TVDEMO, the
Turbo Vision guide examples and so on), compiled with that version. None of them is a probe the
databases were built from. Every function whose name is known from the compiler's map file is
scored. Functions shorter than 16 bytes are left out. The results are in
`data/reports/accuracy-<slug>.csv`, counted over rows with `small=0`:

```bash
csvsql -I -d , --tables a --query "select sum(outcome='correct'), sum(outcome='wrong'),
  sum(outcome='missed') from a where small='0'" data/reports/accuracy-70.csv
```

| version | programs | correct | wrong | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|
| 5.0 | 13 | 356 | 1 | 551 | 0.0028 | 0.3921 |
| 5.5 | 16 | 534 | 1 | 750 | 0.0019 | 0.4156 |
| 6.0 (10-23-1990) | 47 | 2693 | 0 | 2521 | 0.0000 | 0.5165 |
| 6.0 (6-11-1991) | 47 | 2691 | 0 | 2521 | 0.0000 | 0.5163 |
| 7.0 | 23 | 1419 | 0 | 1274 | 0.0000 | 0.5269 |
| 7.01 | 23 | 1428 | 0 | 1267 | 0.0000 | 0.5299 |

How the outcomes and measures are defined:
- **correct**: Function ID gave the function its true name, from a library of the program's
  version.
- **wrong**: a different name, or the true name from another version's library only.
- **missed**: no name.
- Wrong fraction is wrong / (correct + wrong). Recall is correct / (correct + wrong + missed).

The one wrong row in 5.0 and the one in 5.5 are the same case: FIB8087's `System.Check8087`
gets its true name, but matched from the 6.0 libraries, so it is wrong only in version.

The databases favour being right over naming everything. Names that Function ID could confuse
are left out on purpose (see "How names are decided"), and that costs recall.

## Rebuild

`scripts/build` rebuilds all 16 files from Turbo Pascal installs you provide. Borland's files
are not in this repository.

You need:

- **Six Turbo Pascal installs**, one per version, each a directory holding `TPC.EXE`,
  `TURBO.TPL` and the units' interface files as shipped. Give each as `--tp SLUG=DIR`; the slugs
  are `50`, `55`, `60-1990`, `60-1991`, `70` and `701`. The default is `local/tp/SLUG`.
- **The Borland Pascal 7.0 RTL source tree**, holding `SYSTEM.PAS` and the RTL `.ASM` files,
  given as `--rtl-src DIR`.
- **The 7.01 RTL source tree**, separately, given as `--rtl-src-701 DIR`.
- **Ghidra 12.3** at `local/toolchain/ghidra` or `TPFIDB_GHIDRA`.
- **DOSBox-X** at `local/toolchain/dosbox-x/dosbox-x` or `TPFIDB_DOSBOX`.
  `scripts/install-toolchain` copies both into `local/toolchain/`.
- **`ndisasm` and `uv`** on `PATH`.

Then run:

```bash
timeout 6h scripts/build --tp 50=DIR --tp 55=DIR --tp 60-1990=DIR --tp 60-1991=DIR \
    --tp 70=DIR --tp 701=DIR --rtl-src DIR --rtl-src-701 DIR
```

What it does:
- It compiles the probe programs in `probes/` under DOSBox-X and names their functions.
- It imports them into a Ghidra project and builds the four FidDbs and the prototype files.
- The output goes to `dist/rebuild/` (`--out`) and the work files to `local/build-public/`
  (`--work`).
- A rerun resumes. `--steps probes,import,hashes,fidb,protos` runs a subset, and `--help`
  explains every step and refusal.
- No Ghidra preferences may register a user FidDb while it runs; `scripts/ghidra-headless
  --check-prefs` checks that.

Run the tests with `uv run pytest`. Some tests need the local Borland installs or earlier
builds, and skip without them; `-m ghidra` runs the ones that need Ghidra.

The rebuilt files match `fidb/` in content, not in bytes. A FidDb file is a Ghidra database, and
the `.gdt` and sidecar record the sha256 of the FidDbs they are paired with. To compare two
FidDbs, list both with `ListFidDb.java` (every library and function with its name, offset and
size) and compare the listings:

```bash
mkdir -p "$TMPDIR/list"
scripts/ghidra-headless "$TMPDIR/list" p -noanalysis -deleteProject -scriptPath ghidra_scripts \
    -preScript ListFidDb.java fidb/turbo-pascal-real-mode.fidb
```

Compare the `.gdt` files with `BuildTpGdt.java --list FILE`. For the sidecars, compare the JSON
without the `fidbs` and `table_sha256` fields.

## How names are decided

No name is invented. Every name in a database comes from Borland's own artifacts, by one of these
routes:
- **The compiler's map file.** Each version compiles the probe programs in `probes/` with a
  detailed map, which names the routines of every unit except System.
- **System's entries.** These are named from the version's `SYSTEM.PAS` and RTL source (7.x).
  For 5.0, 5.5 and 6.0, they are carried from a newer version where the code is identical, or
  where it sits at the same entry and call site. The results are in
  `data/reports/names-<slug>.csv`.
- **Reviewed lists.** A label of the RTL source placed in the compiled code is used only after
  review; the reviewed rows are in `data/inputs/rtl-names-<slug>.csv` and
  `data/inputs/hand-names-7x.csv`.

Each name records its route in the `source` column of these files.

A name is kept out of a database when Function ID could confuse it with another function. This
happens when two names share one code hash, or when another version holds the same code under
another name; the rules are in `src/tpfidb/collisions.py`. The prototypes come from Borland's
interface sections and documentation, each checked against the compiled code
(`data/reports/prototypes-<slug>.csv`, `validation-<slug>.csv`).

## Data files

`data/inputs/` holds reviewed name rows the build reads; `data/reports/` holds the derived
names, prototypes, structures, validation results, relations and the accuracy results. Columns
you will meet:

- `reviewer`: `controller+review` means the row was independently reviewed and is used;
  `pending` means it was written but not yet reviewed, and nothing reads it as a name.
- `evidence`, `source` and `where`: citations by `FILE:line`. A citation of an `.ASM` or
  `.PAS` file points into the Borland Pascal 7.0 RTL source; a path under `TMPDIR/` points to
  a disassembly dump made on the maintainer's machine. Neither is shipped.
- `source` in the names files: the route a name came from (see "How names are decided").

## License

MIT (see `LICENSE`) for this repository's code, data and the databases in `fidb/`. The
databases hold names, hashes and prototypes only. Borland's compilers, libraries and source are
not included and remain Borland's.
