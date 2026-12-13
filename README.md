# turbo-pascal-fidb

Ghidra's Function ID feature recognizes known library functions by matching hashes of their code
against a database (a `.fidb` file). This repository provides such databases for the Borland
Turbo Pascal runtime and units. Attach them in Ghidra, and it names the library functions in a
real-mode DOS program written in Turbo Pascal (`System.WriteStr`, `Crt.ClrScr`, `Dos.Intr`,
...), so the program's own code stands out. Companion files add the routines' prototypes.

Covered: Turbo Pascal 5.0, 5.5, 6.0 (the 10-23-1990 and 6-11-1991 releases), 7.0 and 7.01.

## The files in `fidb/`

| file | holds |
|---|---|
| `turbo-pascal-real-mode.fidb` | all six versions |
| `turbo-pascal-5-real-mode.fidb` | 5.0 and 5.5 |
| `turbo-pascal-6.0-real-mode.fidb` | both 6.0 releases |
| `turbo-pascal-7-real-mode.fidb` | 7.0 and 7.01 |
| `turbo-pascal-<V>-real-mode.gdt`, `.prototypes.json` | prototypes for one version |

## Use the databases in Ghidra

1. In the CodeBrowser, choose Tools > Function ID > Attach existing FidDb..., and pick
   `fidb/turbo-pascal-real-mode.fidb`, or the family file for your version.
2. Run Analysis > One Shot > Function ID. Matches are labeled `Unit.Name`.

For best results, import with `MzLastPage.java` and run `CreateTpStoredTargets.java` first.
[docs/usage.md](docs/usage.md) explains both.

## Apply the prototypes

This is optional. After Function ID, run `ApplyTpPrototypes.java` with your version's
`.prototypes.json`, or apply its `.gdt` from the Data Type Manager. See
[docs/usage.md](docs/usage.md#4-apply-the-prototypes-optional).

## Which version does my program use

| notice in the EXE | version | database |
|---|---|---|
| `Runtime error ` but no Borland notice | 5.0 or 5.5 | `turbo-pascal-5-real-mode.fidb` |
| `Portions Copyright (c) 1983,90 Borland` | 6.0 (10-23-1990) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,91 Borland` | 6.0 (6-11-1991) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,92 Borland` | 7.0 or 7.01 | `turbo-pascal-7-real-mode.fidb` |

When in doubt, attach the combined file.

## Accuracy

The databases were tested on the demo programs Borland shipped with each version (BGIDEMO,
TVDEMO and others), none of which was used to build them. For every library function in a
demo, the compiler's map file gives its true name, which was compared with what Function ID
called it. A function counts once per program it appears in. Functions under 16 bytes are left
out, because Function ID does not match them reliably.

- **correct:** Function ID gave the right name.
- **wrong:** Function ID gave a name, but not the right one.
- **missed:** Function ID gave no name; the function stays unnamed, as it would without the
  databases.
- **recall:** the share of functions named correctly: correct / (correct + wrong + missed).

| version | correct | wrong | missed | recall |
|---|---|---|---|---|
| 5.0 | 356 | 1 | 551 | 0.39 |
| 5.5 | 534 | 1 | 750 | 0.42 |
| 6.0 (1990) | 2693 | 0 | 2521 | 0.52 |
| 6.0 (1991) | 2691 | 0 | 2521 | 0.52 |
| 7.0 | 1419 | 0 | 1274 | 0.53 |
| 7.01 | 1428 | 0 | 1267 | 0.53 |

A wrong name is worse than none, so the databases leave a function unnamed when it could be
confused with another. That is why so many are missed and almost none are wrong. Misses
include functions whose code is identical to a different function's, and routines the
programs used to build the databases never link.

The single wrong result in 5.0 and 5.5 is the same case: `System.Check8087` in the demo
FIB8087. It gets its correct name, but from the 6.0 entry in the database rather than a 5.x
one, so the test counts it as wrong. The name in your program would still be right.

[docs/data.md](docs/data.md) has the full method.

## Rebuild

`scripts/build` recreates `fidb/` from your own Turbo Pascal installs and the Borland Pascal 7
RTL source, using Ghidra 12.3 and DOSBox-X. See [docs/rebuild.md](docs/rebuild.md).

## How names are decided

No name is invented. Every name comes from Borland's map files, RTL source and interface
sections, and is reviewed where needed. See [docs/data.md](docs/data.md).

## License

MIT (see `LICENSE`) for this repository's code, data and the databases in `fidb/`. The
databases hold names, hashes and prototypes only. Borland's compilers, libraries and source are
not included and remain Borland's.
