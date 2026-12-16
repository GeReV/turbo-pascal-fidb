# How names are decided, and the data files

## Where names come from

No name is invented. Every name in a database comes from Borland's own artifacts, by one of
three routes:

- **The compiler's map file.** Each version compiles the probe programs in `probes/` with a
  detailed map. The map names the routines of every unit except System.
- **System's entries.** For 7.x, these are named from the version's `SYSTEM.PAS` and RTL
  source. For 4.0, 5.0, 5.5 and 6.0, they are carried from a newer version, where the code is
  identical or sits at the same entry and call site. The results are in
  `data/reports/names-<slug>.csv`.
- **Reviewed lists.** A label from the RTL source that is placed in the compiled code is used
  only after review. The reviewed rows are in `data/inputs/rtl-names-<slug>.csv` and
  `data/inputs/hand-names-7x.csv`. For 4.0, `data/inputs/fid-twins-40.csv` adds nine
  reviewed System routines whose Function ID hash equals a reviewed name of another version
  (source `fidtwin`).

TP 4.0's compiler writes no map file itself. Its maps come from `TPC /$T+`, which writes a
`.TPM` file, and the `TPMAP.EXE` shipped with 4.0, which turns that into a `.MAP`. The EXE is
the same with or without `/$T+`.

Each name records its route in the `source` column of these files.

## Names left out

A name is kept out of a database when Function ID could confuse it with another function.
Function ID compares a hash of the code (constants ignored), so the rules work on that hash.
They are in `src/tpfidb/collisions.py` and `scripts/fidcollisions`:

1. **Another version, another name.** Another version holds the same code without this name:
   under another name (Turbo Vision 1.0's `FreeBufMem` is 2.0's `DisposeCache`), or unnamed.
2. **Unit initialization blocks.** Every `Unit.@init` is left out; their code is too much
   alike from unit to unit.
3. **An unnamed twin.** A probe of the same version holds the same code on an unnamed
   function (7.x `System.InOutProc` and the routine after it).
4. **Named twins.** Within one version, differently named functions share one hash, and all
   of their names came from reviewed RTL-source or Function ID twin rows. Then all of them are
   left out (`System.RealAddP`, `RealSubP`, `RealMulP` and `RealDivP`).
5. **The whole identical-code group.** When rule 1 leaves a name out, every other name on that
   hash goes too, in every version. Otherwise a sibling name would land on the excluded
   routine's code. Two groups go this way. 4.0's `Ellipse` has the code of 5.0-7.01's `Sector`,
   so rule 1 removes `Sector` and rule 5 removes `Ellipse`. 4.0's `GetGraphMode` has the code of
   5.0-7.01's `GetMaxX`, `GetMaxY`, `GetX` and `GetY`, so rule 1 removes `GetGraphMode` and
   rule 5 removes those four. Rule 5 also removes, in 6.0 and 7.x, `Turbo3.NormVideo`.

## Prototypes

The prototypes come from Borland's interface sections and documentation. Each one is checked
against the compiled code; see `data/reports/prototypes-<slug>.csv` and
`data/reports/validation-<slug>.csv`.

## The data files

- **`data/inputs/`** holds the reviewed name rows the build reads, and
  `tpmap-aliases.csv`, the reviewed list of held-out addresses with two names (see Accuracy).
- **`data/reports/`** holds the derived names, prototypes, structures, validation results,
  relations and accuracy results.

Columns you will meet:

- **`reviewer`:** `controller+review` means the row was independently reviewed and is used.
  `pending` means it was written but not yet reviewed, and nothing reads it as a name.
- **`evidence`, `source` and `where`:** citations by `FILE:line`. A citation of an `.ASM` or
  `.PAS` file points into the Borland Pascal 7.0 RTL source. A path under `TMPDIR/` points to a
  disassembly dump made on the maintainer's machine. Neither is shipped.
- **`source`, in the names files:** the route a name came from (see above).

## Accuracy

### How it is measured

The test set is the demo programs Borland shipped with each version, compiled with that version
(BGIDEMO, TVDEMO, the Turbo Vision guide examples and so on). None of them was used to build the
databases.

Every library function whose name the compiler's map file gives is scored, once per program it
appears in. Functions shorter than 16 bytes are left out. The figures are measured with the combined file
(`turbo-pascal-real-mode.fidb`): with right-name scoring a few correct rows come from another
family's library, so a single family file can score slightly lower. The outcomes:

- **correct:** the function got its true name. A right name counts as correct whichever
  version's library supplied it.
- **wrong:** it got a different name.
- **missed:** it got no name.
- **recall:** correct / (correct + wrong + missed), the share named correctly.

### Function ID alone

These results are in `data/reports/accuracy-<slug>.csv`, counted over rows with `small=0`:

```bash
csvsql -I -d , --tables a --query "select sum(outcome='correct'), sum(outcome='wrong'),
  sum(outcome='missed') from a where small='0'" data/reports/accuracy-70.csv
```

| version | programs | correct | wrong | missed | recall |
|---|---|---|---|---|---|
| 4.0 | 10 | 241 | 0 | 334 | 0.42 |
| 5.0 | 13 | 353 | 0 | 555 | 0.39 |
| 5.5 | 16 | 527 | 0 | 758 | 0.41 |
| 6.0 (10-23-1990) | 47 | 2677 | 0 | 2537 | 0.51 |
| 6.0 (6-11-1991) | 47 | 2675 | 0 | 2537 | 0.51 |
| 7.0 | 23 | 1415 | 0 | 1278 | 0.53 |
| 7.01 | 23 | 1424 | 0 | 1271 | 0.53 |

In 5.0 and 5.5, FIB8087's `System.Check8087` gets its true name from the 6.0 libraries, which
is correct. Leaving out `Graph.Sector` and `Graph.Ellipse` (rules 1 and 5) costs 26 correct
rows each across 5.0-7.01. Kept, they would put wrong names on each other's code.

For 4.0, a map that `TPMAP` made lists a placeholder `@` for a unit with no initialization
code, at another public's address. Those rows are dropped from the truth, a row listed twice
counts once, and where one routine has two names (Graph3's `HiResColor` and
`GraphBackground`) either name is correct. Such an address must be listed in
`data/inputs/tpmap-aliases.csv`; any other address with two names of one unit is an error.

### With the recommended setup

These figures were measured on three versions, with the six-version database, before 4.0
and rule 5 were added and while a right name from another version's library still counted as
wrong (the one wrong row in 5.5). **Stored targets** means
`CreateTpStoredTargets.java` was run before Function ID. **Prototypes** means
`ApplyTpPrototypes.java` was also run, and its derived names were scored like Function ID
names. Each cell is correct / wrong / missed, then recall:

| version | Function ID alone | + stored targets | + prototypes |
|---|---|---|---|
| 5.5 | 534 / 1 / 750, 0.42 | 672 / 1 / 612, 0.52 | 697 / 1 / 545, 0.56 |
| 6.0 (10-23-1990) | 2693 / 0 / 2521, 0.52 | 3017 / 0 / 2197, 0.58 | 3074 / 0 / 1990, 0.61 |
| 7.0 | 1419 / 0 / 1274, 0.53 | 1594 / 0 / 1099, 0.59 | 1625 / 0 / 991, 0.62 |

- **No new wrong names:** neither step added a wrong name, and no function that was correct
  became incorrect.
- **Where stored targets gain:** the file routines, the critical-error handler and Crt's output
  driver.
- **Where prototypes gain:** `FileClose`, `HeapFailure`, the interrupt handlers, `CtrlBreak`
  and `CrtReturn`. Many derived names are under 16 bytes and so fall outside the scored set, so
  the gain is larger than the table shows.

### What is still missed

The 991 misses left in 7.0 with both steps break down like this:

- **In the database but not matched: 62%.**
  - Most have no function at that address: library code the program never calls, for example
    `System.AppendText`.
  - Many are very short routines (fewer than 15 code units), below Function ID's matching
    threshold: `StackCheck`, `FillMem`, `BlockMove`.
  - Some lie inside another function. `System.Terminate` is reached by falling through from
    `HaltTurbo`, so it is part of `HaltTurbo`'s function.
- **Not in the database: 33%.** Most are stubs too small to fingerprint (`HaltTurbo`,
  `FlushText`, `Overflow`, `RangeError`). The rest never occur in the programs the databases
  are built from.
- **Left out because of a collision: 5%.** These are unit initialization blocks, and routines
  whose code another version uses under a different name.

One wrong name was seen on a function under 16 bytes, which is therefore not scored: in the
demo TVFM, the 14-byte `System.RTrunc` was named `RRound`.
