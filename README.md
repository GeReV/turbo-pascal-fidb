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
"Turbo Pascal 6.0 (10-23-1990)" archive, `$TP_RUN` is a scratch run directory, `NAME`,
`UNIT1,UNIT2`, `PROBE.PAS`/`PROBE.EXE` and `HELD.EXE` stand for the round-1 values.

```bash
scripts/manifest check                                              # 1. verify inputs against inputs/manifest.csv
scripts/extract "$TP_ARCHIVES/ARCHIVE.7z" local/extract/tp60-1990   # 2. unpack (outdir must be absent or empty)
# 3. install (round-1 work, not built yet): copy or INSTALL the distribution into local/tp/6.0/
scripts/dosrun --dir local/tp/6.0 -- "TPC PROBE.PAS"                # 4. compile the probes with TPC under DOSBox-X (add the detailed-map option per spec section 4)
# 5. tpmap (round-1 work, not built yet): parse the TP map into the same NameRow list as tpfidb.owmap.parse_map
scripts/fidimport --project local/ghidra/NAME --folder "Turbo Pascal/6.0/default" \
                  --exe local/tp/6.0/PROBE.EXE --names $TP_RUN/names.csv --ledger $TP_RUN/ledger.csv
scripts/fidbuild --project local/ghidra/NAME --root "/Turbo Pascal" \
                 --out dist/turbo-pascal-6.fidb --units UNIT1,UNIT2
scripts/fidmatch --fidb dist/turbo-pascal-6.fidb --exe local/tp/6.0/HELD.EXE --out $TP_RUN/matches.csv
scripts/fidvalidate --truth $TP_RUN/truth.csv --matches $TP_RUN/matches.csv \
                    --functions $TP_RUN/matches.functions.csv --library "Turbo Pascal/6.0/default" \
                    --units UNIT1,UNIT2
```

Run `scripts/<name> --help` for each command's exact flags. The fixture result that
round 1 is compared against is n=4 functions from Open Watcom: 4 of 4 functions of at least
16 bytes named correctly, wrong_fraction 0.0000, recall 1.0000. HELD's library code is
byte-identical to PROBE's, so it is the easiest case, and it cannot bound a 1% wrong
fraction.
