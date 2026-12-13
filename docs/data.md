# How names are decided, and the data files

## Where names come from

No name is invented. Every name in a database comes from Borland's own artifacts, by one of
three routes:

- **The compiler's map file.** Each version compiles the probe programs in `probes/` with a
  detailed map. The map names the routines of every unit except System.
- **System's entries.** For 7.x, these are named from the version's `SYSTEM.PAS` and RTL
  source. For 5.0, 5.5 and 6.0, they are carried from a newer version, where the code is
  identical or sits at the same entry and call site. The results are in
  `data/reports/names-<slug>.csv`.
- **Reviewed lists.** A label from the RTL source that is placed in the compiled code is used
  only after review. The reviewed rows are in `data/inputs/rtl-names-<slug>.csv` and
  `data/inputs/hand-names-7x.csv`.

Each name records its route in the `source` column of these files.

## Names left out

A name is kept out of a database when Function ID could confuse it with another function. This
happens when two names share one code hash, or when another version holds the same code under
another name. The rules are in `src/tpfidb/collisions.py`.

## Prototypes

The prototypes come from Borland's interface sections and documentation. Each one is checked
against the compiled code; see `data/reports/prototypes-<slug>.csv` and
`data/reports/validation-<slug>.csv`.

## The data files

- **`data/inputs/`** holds the reviewed name rows the build reads.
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
appears in. Functions shorter than 16 bytes are left out. The outcomes:

- **correct:** the function got its true name, from a library of the program's version.
- **wrong:** it got a different name, or the true name only from another version's library.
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
| 5.0 | 13 | 356 | 1 | 551 | 0.39 |
| 5.5 | 16 | 534 | 1 | 750 | 0.42 |
| 6.0 (10-23-1990) | 47 | 2693 | 0 | 2521 | 0.52 |
| 6.0 (6-11-1991) | 47 | 2691 | 0 | 2521 | 0.52 |
| 7.0 | 23 | 1419 | 0 | 1274 | 0.53 |
| 7.01 | 23 | 1428 | 0 | 1267 | 0.53 |

The one wrong row in 5.0 and the one in 5.5 are the same case. FIB8087's `System.Check8087` gets
its true name, but it is matched from the 6.0 libraries, so it is wrong only in version.

### With the recommended setup

These figures were measured on three versions. **Stored targets** means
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
