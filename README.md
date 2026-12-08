# tp-fidb

Builds a Ghidra Function ID (FID) database for Turbo Pascal, so Pascal RTL and
unit functions in real-mode DOS binaries are named automatically.

Design: see `docs/superpowers/specs/2026-12-08-tp-fidb-design.md`.

Borland files are never committed.

## Round 1: TP 6.0 (10-23-1990), handoff

Round 1 runs TP 6.0 end to end, and it **requires the user's go-ahead** before any Borland
input is touched. Nothing below has been run on Borland input yet. Steps 3 and 5 are not
built: they are round-1 work.

Placeholders: `$TP_ARCHIVES` is the directory holding the archives, `ARCHIVE.7z` is the
"Turbo Pascal 6.0 (10-23-1990)" archive, `$TP_RUN` is a scratch run directory, `NAME` is the
Ghidra project name, and `PROBE` and `HELD` are the probe and held-out program names (their
sources are `PROBE.PAS` and `HELD.PAS`). `UNITS` is the real TP library unit list (e.g.
`System,Crt`): the same list goes to `fidbuild --units` and `fidvalidate --units`, and the
probe and held-out units are excluded from it.

```bash
mkdir -p "$TP_RUN" local/extract local/tp/6.0 local/ghidra dist     # dirs the steps below need
scripts/manifest check --dir "$TP_ARCHIVES"                         # 1. verify inputs against inputs/manifest.csv
scripts/extract "$TP_ARCHIVES/ARCHIVE.7z" local/extract/tp60-1990   # 2. unpack (outdir must be absent or empty)
# 3. install (round-1 work, not built yet): copy or INSTALL the distribution into local/tp/6.0/
scripts/dosrun --dir local/tp/6.0 -- "TPC PROBE.PAS" "TPC HELD.PAS" # 4. compile PROBE and HELD with TPC under DOSBox-X, maps on (flag per spec section 4)
# 5. tpmap (round-1 work, not built yet): parse a TP map into the same NameRow list as tpfidb.owmap.parse_map
#    names CSV (header address,name,unit,source) on stdout, for the PROBE and HELD maps:
tpmap local/tp/6.0/PROBE.MAP > $TP_RUN/names.csv
tpmap local/tp/6.0/HELD.MAP  > $TP_RUN/truth.csv
#    the load segment tpmap is given must equal the segment Ghidra imports the EXE at. owmap's
#    default 0x1000 was measured for the fixture; tpmap's must be checked the same way.
scripts/fidimport --project local/ghidra/NAME --folder "Turbo Pascal/6.0 (10-23-1990)/default" \
                  --exe local/tp/6.0/PROBE.EXE --names $TP_RUN/names.csv --ledger $TP_RUN/ledger.csv
scripts/fidbuild --project local/ghidra/NAME --root "/" \
                 --out dist/turbo-pascal-6.fidb --units UNITS
scripts/fidmatch --fidb dist/turbo-pascal-6.fidb --exe local/tp/6.0/HELD.EXE --out $TP_RUN/matches.csv
scripts/fidvalidate --truth $TP_RUN/truth.csv --matches $TP_RUN/matches.csv \
                    --functions $TP_RUN/matches.functions.csv --library "Turbo Pascal/6.0 (10-23-1990)/default" \
                    --units UNITS
```

**Ghidra steps run serially.** `fidimport`, `fidbuild` and `fidmatch` share `local/ghidra-home`
(Ghidra's settings and cache), so never run two of them at once, in any combination.
`fidimport` also takes a lock beside the project, which only protects it against another
`fidimport`.

Exit 3 means "output already exists" in `extract`, `fidimport`, `fidbuild`, `fidmatch` and
`install-toolchain`: none of them overwrite or merge. `extract` exits 5 when nothing came out
of the archive, and prints every member it skipped.

Run `scripts/<name> --help` for each command's exact flags. `--root "/"` is required: fidbuild
expects exactly family/version/variant below ROOT, and `--folder` above puts the program at
`Turbo Pascal/6.0 (10-23-1990)/default` (the spec's version form, which
`fidvalidate --library` must repeat exactly).

The fixture result is a smoke result, not a baseline: n=4 functions from Open Watcom, 4 of 4
functions of at least 16 bytes named correctly, wrong_fraction 0.0000, recall 1.0000. HELD's
library code is byte-identical to PROBE's, so it is the easiest case, and it cannot bound a
1% wrong fraction.
