# turbo-pascal-fidb

Ghidra's Function ID feature recognizes known library functions by matching hashes of their code
against a database (a `.fidb` file). This repository provides such databases for the Borland
Turbo Pascal runtime and units. Attach them in Ghidra, and it names the library functions in a
real-mode DOS program written in Turbo Pascal (`System.WriteStr`, `Crt.ClrScr`, `Dos.Intr`,
...), so the program's own code stands out. Companion files add the routines' prototypes.

Covered: Turbo Pascal 4.0 (the 12-16-1987 release), 5.0, 5.5, 6.0 (the 10-23-1990 and
6-11-1991 releases), 7.0 and 7.01.

## The files in `fidb/`

| file | holds |
|---|---|
| `turbo-pascal-real-mode.fidb` | all seven versions |
| `turbo-pascal-4-real-mode.fidb` | 4.0 |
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

## Known issues

On its own, Function ID names about half of the library functions in a typical program. It
almost never gives a wrong name, because a name it could confuse is left out. Most of the rest
can be recovered:

- **Routines nothing calls directly.** The runtime reaches its file routines
  (`System.FileOpen`, `FileRead`, `FileWrite`, ...), Crt's output driver and the critical-error
  handler only through stored pointers. Ghidra creates no function there, so Function ID has
  nothing to match. **Fix:** run `CreateTpStoredTargets.java` before Function ID.
- **Routines that are installed, not called.** `System.FileClose`, `HeapFailure`, the interrupt
  handlers, `Crt.CtrlBreak` and `Crt.CrtReturn` cannot be matched by Function ID. **Fix:** run
  `ApplyTpPrototypes.java`, which names them from the code that installs them.
- **Very short routines** stay unnamed. They are below Function ID's matching threshold
  (`System.StackCheck`, `HaltTurbo`, `RangeError`, ...). Rarely, a very short routine gets the
  wrong name: in one Borland demo, the 14-byte `System.RTrunc` was named `RRound`. Treat names
  on functions under 16 bytes with suspicion.
- **Library code the program never calls.** A program carries whole runtime modules, including
  routines it never uses (for example `System.AppendText`). Ghidra creates no function for
  them. If you need one, define a function at its start and run Function ID again. It is
  named if it is long enough.
- **Routines that run into each other.** `System.HaltTurbo` falls through into
  `System.Terminate`, so Ghidra makes one function, named `HaltTurbo`.
- **Names left out on purpose.** When two routines have identical code, neither name is in the
  database, because Function ID cannot tell them apart. Examples are unit initialization
  blocks such as `Crt.@init`, and routines another version uses under a different name. When
  one name is left out this way, every other name on the same code goes too, in every
  version. So `Graph.Sector`, `Ellipse`, `GetGraphMode`, `GetMaxX`, `GetMaxY`, `GetX` and
  `GetY` are in no library: 4.0's `Ellipse` has `Sector`'s code, and 4.0's `GetGraphMode` has
  the code that 5.0-7.01 give `GetMaxX`, `GetMaxY`, `GetX` and `GetY`, so each group is left
  out whole. `Turbo3.NormVideo` is in none of the 6.0 and 7.x libraries.
- **Identical code across versions** may be named from another version's library. The name is
  still right, and it counts as correct whichever version's library supplied it.
- **TP 4.0's first release.** The 4.0 library is built from the 12-16-1987 release. The
  11-17-1987 release has a different `GRAPH.TPU`, whose `Graph.InitGraph` differs in one call,
  so a program linked with it does not get that routine named. The other 4.0 routines are the
  same in both releases.

With both fixes applied, about 62% of the library functions in Borland's 7.0 demo programs got
their correct name, up from 53% with Function ID alone, with no wrong names on functions of 16
bytes or more. That was measured with the earlier six-version database; Function ID alone
gives 7.0 the same 53% today. The figures for every version are in
[docs/data.md](docs/data.md#accuracy).

## Which version does my program use

| notice in the EXE | version | database |
|---|---|---|
| `Runtime error ` but no Borland notice | 4.0, 5.0 or 5.5 | `turbo-pascal-4-real-mode.fidb` or `turbo-pascal-5-real-mode.fidb` |
| `Portions Copyright (c) 1983,90 Borland` | 6.0 (10-23-1990) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,91 Borland` | 6.0 (6-11-1991) | `turbo-pascal-6.0-real-mode.fidb` |
| `Portions Copyright (c) 1983,92 Borland` | 7.0 or 7.01 | `turbo-pascal-7-real-mode.fidb` |

When in doubt, attach the combined file.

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
