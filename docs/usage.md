# Using the databases in Ghidra

The commands below use `scripts/ghidra-headless`, a thin wrapper around Ghidra's
`analyzeHeadless`. Point it at your Ghidra with `TPFIDB_GHIDRA=/path/to/ghidra`, or call
`analyzeHeadless` yourself with the same arguments. Run them from the repository root, because
`-scriptPath ghidra_scripts` is relative. Headless Ghidra exits 0 even when a script fails, so
judge each run by the `OK` line its script logs.

## 1. Import the program with `MzLastPage`

Ghidra's MZ loader drops the last 512-byte page of a file whose header says 0 bytes are used in
the last page. DOS reads that 0 as a full page. A Turbo Pascal EXE whose size is a multiple of
512 loses that code, and Function ID cannot match what is not loaded. `MzLastPage.java` loads
the page and applies its relocations:

```bash
scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -import TARGET.EXE \
    -processor "x86:LE:16:Real Mode" -scriptPath ghidra_scripts \
    -preScript MzLastPage.java TARGET.EXE "$TMPDIR/mz-ledger.csv"
```

The log must contain `MZLASTPAGE OK`. A file that does not need it is left unchanged.

## 2. Create the stored-pointer routines (recommended)

Some runtime routines are never called: the runtime only stores their far pointer. These are
the text-file driver procedures, Crt's driver, HeapError and the interrupt handlers it
installs. Auto-analysis makes no function there, so Function ID cannot name them.
`CreateTpStoredTargets.java` finds them in the bytes, asks Function ID, and keeps only the
functions it names:

```bash
scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
    -scriptPath ghidra_scripts \
    -postScript CreateTpStoredTargets.java --fidb fidb/turbo-pascal-real-mode.fidb
```

The log must contain `CREATETPSTOREDTARGETS OK`. `--dry-run` lists candidates only, and
`--undo` removes what it created. The script header gives every rule.

## 3. Attach a database and run Function ID

In the CodeBrowser:
1. Choose Tools > Function ID > Attach existing FidDb..., and pick
   `fidb/turbo-pascal-real-mode.fidb`. If you know the version, pick its family file instead
   (see the README's version table).
2. Check that it is ticked under Tools > Function ID > Choose active FidDbs....
3. Run Analysis > One Shot > Function ID, or re-run auto-analysis with the Function ID analyzer
   on.

Matches are labeled `Unit.Name`.

## 4. Apply the prototypes (optional)

Run this after Function ID, using the files of the program's version.

### The sidecar (`.prototypes.json`)

The sidecar holds every reviewed prototype, at its exact register and stack storage. Run
`ApplyTpPrototypes.java` with the project closed in the GUI:

```bash
scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
    -scriptPath ghidra_scripts \
    -postScript ApplyTpPrototypes.java fidb/turbo-pascal-7.0-real-mode.prototypes.json \
    LEDGER.csv [SOURCETYPE]
```

- **Matching and conventions:** functions are matched by their full `Unit.Name`, and the
  script installs the calling conventions the routines need.
- **Ledger:** it writes `LEDGER.csv`, which must not exist yet.
- **Rollback:** everything happens in one transaction, so any failure rolls everything back.
- **`SOURCETYPE`:** `AI` (the default), `IMPORTED`, `USER_DEFINED` or `ANALYSIS`.
- **Derived names:** it also names routines that no call reaches, from the routine that
  installs them. These are the interrupt handlers, HeapFailure, Crt.CtrlBreak, FileClose and
  Crt.CrtReturn; for 4.0, only Crt.CrtReturn. They are tagged `TP_DERIVED`.

The log must contain `APPLYTPPROTOTYPES OK`. `--list SIDECAR.json` lists the contents without
changing anything.

### The `.gdt` (data type archive)

The `.gdt` holds only what Ghidra's stock 16-bit calling conventions can express.

1. In the Data Type Manager, open it with Open File Archive....
2. Right-click it and choose Apply Function Data Types.

The definitions are under `/TP-RTL/<version>/<Unit>/<Name>`. Ghidra's apply matches only the
part of a name after its last `.`, so a base name two units share is left out of the `.gdt`.
Examples are `Arc` and `Circle` (Graph and Graph3) and `ClearScreen` (Drivers and Graph3). Use
the sidecar for those.
