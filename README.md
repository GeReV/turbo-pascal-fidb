# turbo-pascal-fidb

Ghidra Function ID databases for the Borland Turbo Pascal runtime and units. When you analyse a
real-mode DOS program written in Turbo Pascal, Ghidra names its library functions
(`System.WriteStr`, `Crt.ClrScr`, `Dos.Intr`, ...) on its own, so the program's own code stands
out. Companion files add the routines' prototypes.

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
2. Run Analysis > One Shot > Function ID. Matches are labelled `Unit.Name`.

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

These figures come from Borland's demo programs for each version, which were not used to build
the databases. Functions under 16 bytes are excluded.

| version | correct | wrong | missed | recall |
|---|---|---|---|---|
| 5.0 | 356 | 1 | 551 | 0.39 |
| 5.5 | 534 | 1 | 750 | 0.42 |
| 6.0 (1990) | 2693 | 0 | 2521 | 0.52 |
| 6.0 (1991) | 2691 | 0 | 2521 | 0.52 |
| 7.0 | 1419 | 0 | 1274 | 0.53 |
| 7.01 | 1428 | 0 | 1267 | 0.53 |

The databases favour being right over naming everything: names Function ID could confuse are
left out. [docs/data.md](docs/data.md) has the method and the definitions.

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
