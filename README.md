# tp-fidb

Builds a Ghidra Function ID (FID) database for Turbo Pascal, so Pascal RTL and
unit functions in real-mode DOS binaries are named automatically.

Design: see `docs/superpowers/specs/2026-12-08-tp-fidb-design.md` (§12 is the round-1
amendment) and its round-2 addenda `docs/superpowers/specs/2026-12-09-tp-fidb-round2-60-1991-design.md`
and `docs/superpowers/specs/2026-12-09-tp-fidb-round2-55-design.md`. The current measurements
are in `reports/round2-55.md` (round 2, step 2: TP 5.5 added); step 1's (TP 6.0 (6-11-1991)
added) are in `reports/round2.md`, and round 1's in `reports/round1.md` (start with its Final
section). The project state is in `notes/STATE.md`.

Borland files are never committed: not the archives, binaries, TPL/TPU/EXE/MAP files, RTL
source, Ghidra projects, or `dist/*.fidb`. Everything Borland-derived lives under the
git-ignored `local/`; only names, addresses and hashes are committed, in `reports/` and
`inputs/hand-names-*.csv`.

## The database (round 2, step 2)

`dist/r5/turbo-pascal-real-mode.fidb` (built locally, not committed) is one FidDb for the
`x86:LE:16:Real Mode` language with five libraries and 2193 functions:

| library (family/version/variant) | probes |
|---|---|
| `Turbo Pascal/5.5/real-mode` | 8 (no PROBETV: 5.5 has no Turbo Vision) |
| `Turbo Pascal/6.0 (10-23-1990)/real-mode` | 9 |
| `Turbo Pascal/6.0 (6-11-1991)/real-mode` | 9 |
| `Turbo Pascal/7.0 (1992)/real-mode` | 9 |
| `Turbo Pascal/7.01/real-mode` | 9 |

Per-version files are built from the same project with the same exclusions; together they
hold exactly the combined file's functions (308 + 841 + 1044 = 2193):

| file | libraries | functions |
|---|---|---|
| `dist/r5/turbo-pascal-5-real-mode.fidb` | 5.5 (5.0 joins it in a later step) | 308 |
| `dist/r5/turbo-pascal-6.0-real-mode.fidb` | 6.0 (10-23-1990), 6.0 (6-11-1991) | 841 |
| `dist/r5/turbo-pascal-7-real-mode.fidb` | 7.0 (1992), 7.01 | 1044 |

**The `dist/r5/` files are new and not yet promoted.** The top-level `dist/*.fidb` files are
still step 1's four-library build (`reports/round2.md`: combined 1921, 6.0 867, 7 1054) and
were not touched. The user decides when the `dist/r5/` files replace them.

```
scripts/fidbuild --project local/ghidra/tpfid5/tpfid5 --root / --exclude local/r5/exclude.tsv \
  --out dist/r5/turbo-pascal-5-real-mode.fidb --units <the 5.5 units> \
  --libraries "Turbo Pascal/5.5/real-mode"
scripts/fidbuild --project local/ghidra/tpfid5/tpfid5 --root / --exclude local/r5/exclude.tsv \
  --out dist/r5/turbo-pascal-6.0-real-mode.fidb --units <the 6.0 units> \
  --libraries "Turbo Pascal/6.0 (10-23-1990)/real-mode,Turbo Pascal/6.0 (6-11-1991)/real-mode"
scripts/fidbuild --project local/ghidra/tpfid5/tpfid5 --root / --exclude local/r5/exclude.tsv \
  --out dist/r5/turbo-pascal-7-real-mode.fidb --units <the 7.x units> \
  --libraries "Turbo Pascal/7.0 (1992)/real-mode,Turbo Pascal/7.01/real-mode"
```

`--units` per file is `scripts/tpheldout units --own-dir probes` over that file's versions'
probe NAMES.csv (`local/r5/lib/<slug>/*/NAMES.csv`), because a listed unit with no function
fails the build: 6.0 spells `COLORSEL`/`MSGBOX` and has no `Strings`, and 5.5 has no Turbo
Vision units. The exact lists are in `reports/round2-55.md`. The held-out scores below were
measured on the combined file only. Use the per-version file when the target's version is
known; the exclusions were computed across all five versions, so a name kept out of one file
is also kept out of the others.

Names are stored as `Unit.Name` (`System.Write`, `Crt.ClrScr`): FID keeps a bare symbol
name, so the unit goes into it. Held-out scores per version (`reports/round2-55.md`):

| version | programs | correct (single-library) | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.5 | 16 | 394 (137) | 1 | 0 | 517 | **0.0025** PASS | **0.4320** FAIL |
| 6.0 (10-23-1990) | 47 | 2430 (195) | 9 | 0 | 2006 | **0.0037** PASS | **0.5467** FAIL |
| 6.0 (6-11-1991) | 47 | 2429 (86) | 9 | 0 | 2004 | **0.0037** PASS | **0.5468** FAIL |
| 7.0 (1992) | 23 | 1203 (7) | 0 | 0 | 1153 | **0.0000** PASS | **0.5106** FAIL |
| 7.01 | 23 | 1211 (16) | 0 | 0 | 1145 | **0.0000** PASS | **0.5140** FAIL |

Precision passes the bar (wrong fraction at most 0.01) for every version. Recall fails the
0.80 bar: about half of the runtime functions in an unseeded target do not exist as Ghidra
functions when FID runs (see `notes/STATE.md`). The numbers are in-sample for the exclusion
rules; see the caveat in `reports/round1.md`. The 6.0 (6-11-1991) set is in-sample too: 51 of
its 52 demo sources are byte-identical to 6.0 (10-23-1990)'s (`reports/round2.md`). Rows are
functions not marked small (size at least 16 bytes or unknown). A match counts as correct when
the true version is among those reported.

- **5.5** is scored on its own demos (24 programs, 16 scored, 8 skipped for a missing `.OBJ`),
  with the units of its own library only: its demos ship their own `Objects`/`Drivers` units,
  which are program code there. Its one wrong row (FIB8087 Check8087) is the right name with
  only the 6.0 libraries reported.
- **Against step 1**, each existing version lost 2 correct rows, both in BGIDEMO: System.RSin,
  newly excluded because a 5.5 probe holds its FID hash on an unnamed entry, and
  System.RealCmp, whose loss is inferred, not measured, to follow from that. Every other row
  has the same outcome.

### Using it in Ghidra

1. **Import the target with the MzLastPage pre-script.** Ghidra's MzLoader drops the last
   512-byte page of an MZ file whose header field `e_cblp` (bytes used in the last page) is
   0; DOS reads 0 as a full page. Any TP EXE whose size is a multiple of 512 loses that code,
   so FID can never match the routines in it. `ghidra_scripts/MzLastPage.java` loads the page
   from the file and re-applies its relocations; Ghidra itself is not patched. It is a
   headless script that takes two arguments (the EXE and a ledger CSV), so import the
   target headless and open the project in the GUI afterwards:

   ```bash
   scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -import TARGET.EXE \
       -processor "x86:LE:16:Real Mode" -scriptPath ghidra_scripts \
       -preScript MzLastPage.java TARGET.EXE "$TMPDIR/mz-ledger.csv"
   ```

   Run it from the repo root: `-scriptPath ghidra_scripts` is a relative path. The log must
   contain `MZLASTPAGE OK` (headless Ghidra exits 0 even when a script fails).
   A file with `e_cblp` != 0 is left unchanged (`initialized=0`).
   Checked on TP 6.0 PROBE87 (`e_cblp` 0): `MZLASTPAGE OK initialized=512 relocated=0`.
2. **Attach the database.** In the CodeBrowser: Tools > Function ID > Attach existing
   FidDb..., choose `dist/turbo-pascal-real-mode.fidb` (or a `dist/r5/` file), then check it is ticked under
   Tools > Function ID > Choose active FidDbs... (untick the others to see only its names).
3. **Run Function ID.** Analysis > One Shot > Function ID (or re-run auto-analysis with the
   Function ID analyzer on). Matches are labelled `Unit.Name`.

`scripts/fidmatch --fidb dist/turbo-pascal-real-mode.fidb --exe TARGET.EXE --out m.csv`
does steps 1-3 in a throwaway project with only this FidDb active and writes the matches
to a CSV, which is the quickest way to see what the database names in a target.

## How it is built and scored

`scripts/round1-build` is the one driver, for all five versions (see its `--help` for every
step and refusal):

```bash
timeout 28800 scripts/round1-build --work local/r5 --project local/ghidra/tpfid5/tpfid5 \
    --db dist/r5/turbo-pascal-real-mode.fidb    # full run; exit 3 if any output exists
scripts/round1-build --rescore --work ... --project ... --db ...   # keep the db, rematch
```

It expects the TP installs in `local/tp/<slug>` (`scripts/tpinstall`; slugs `55`, `60-1990`,
`60-1991`, `70`, `701`), the probe builds in `local/build/<slug>/<PROBE>`
(`scripts/tpprobes <slug>`), the BP7 RTL source in `local/round1/rtl00` (made by hand: see
`notes/STATE.md`, "Inputs no committed step produces"), the 5.5 and 6.0 System names
`reports/names-55.csv` (`scripts/tpxmatch`, with the reviewed rows of
`inputs/hand-names-55.csv`), `reports/names-60-1990.csv` (`scripts/tptiers`) and
`reports/names-60-1991.csv` (`scripts/tpcarry`, with the reviewed rows of
`inputs/hand-names-60-1991.csv`), and the reviewed 7.x RTL names `inputs/hand-names-7x.csv`.
It writes `reports/accuracy-<slug>.csv` and prints one `ACCURACY` line per version.

It refuses (exit 1) while the headless Ghidra preferences (`local/ghidra-home`) register a
user FidDb (a non-blank `FID.USER.ADDED`), checked at the start and before every Ghidra step:
Function ID would apply that database's names during import and the library would silently
lose them (round 2 step 2's discarded first run, `reports/round2-55.md`).

**TP 5.5 install.** Most of 5.5 is inside nine `.ARC` archives, which `scripts/tpunarc`
unpacks with the disk's own `UNPACK.COM` under DOSBox-X (each checked against its `/V`
listing and `/T` CRC test). From the manifest archive `Borland Turbo Pascal 5.5 (3.5).7z`:

```bash
scripts/manifest check --dir DIR
scripts/extract "DIR/Borland Turbo Pascal 5.5 (3.5).7z" local/round2/x55a
timeout 1800 scripts/tpunarc --from local/round2/x55a --out local/round2/x55a-arc
scripts/tpinstall --from local/round2/x55a --from local/round2/x55a-arc --out local/tp/55
```

Expected: `UNARCED …: 9 archives, 110 files` and `INSTALLED local/tp/55: 128 files`.

### Where each name comes from (`source` column of every names CSV)

| source | versions | meaning |
|---|---|---|
| `tpmap` | all | route A: the TPC detailed map (`/GD`) names the non-System units' routines |
| `syspas` | 7.0, 7.01 | route B: System TPU entry *k* (1-154) is the *k*-th MSDOS `external` of the BP7 `SYSTEM.PAS` |
| `rtl` | 7.0, 7.01 | System entries 155-187, named from the BP7 RTL source (PUBLIC labels or OBJ PUBDEFs), every row independently reviewed |
| `exact` | 6.0 | byte-identical to the named 7.x routine after relocation masking |
| `same-code` | 6.0 | same FID full hash as exactly one 7.x entry, the same index |
| `same-slot` | 6.0 | different code, same entry index, and called from the same source position in both versions' probes |
| `hand` | 6.0, 5.5 | no 7.x counterpart; named from a Borland artifact (BP7 RTL source, EM86/EM87.OBJ PUBDEFs), reviewed, evidence in `inputs/hand-names-60.csv`. In 6.0 (6-11-1991): the 6 entries whose code differs from 1990, reviewed, evidence in `inputs/hand-names-60-1991.csv`. In 5.5: the 36 twins of named 6.0 entries whose relocations or callees differ, each reviewed (spec ruling B), evidence in `inputs/hand-names-55.csv` |
| `carried` | 6.0 (6-11-1991), 5.5 | 6.0 (6-11-1991): the entry's masked TPU bytes equal 6.0 (10-23-1990)'s at the same index, so it takes the 1990 name (150 rows; `reports/carry-60-1991.md`). 5.5: `scripts/tpxmatch` matches the entry to a named 6.0 (10-23-1990) entry by identical code (bytes, fixups, canonical relocations, call targets; never across an undecoded relocation record), 92 rows (`reports/xmatch-55.md`) |

### Names kept out of the database (`scripts/fidcollisions`)

FID cannot tell apart two functions with one full hash, so a name is excluded when:
1. another version's probes hold its hash under another name, or unnamed (a rename such as
   TV 1.0 FreeBufMem = TV 2.0 DisposeCache);
2. it is a unit initialization block (`Unit.@init`): a precaution with no measured case (the
   case it was added for was a truth bug), kept by ruling; it costs about 18 / 10 / 10
   correct rows (6.0 / 7.0 / 7.01);
3. a probe of its own version holds its hash on an unnamed function (7.x InOutProc and the
   unnamed FlushProc after it).

Rules and their reasons: `src/tpfidb/collisions.py`.

## Commands

Every command takes `--help`, exits 2 on a usage error, and runs as `scripts/<name>`.

| command | what it does |
|---|---|
| `manifest` | validate `inputs/manifest.csv` against a directory of archives |
| `extract` | unpack a .7z or .zip of floppy images into plain files |
| `tpinstall` | unpack a TP version's distribution zips into one flat directory |
| `install-toolchain` | vendor Ghidra, DOSBox-X and Open Watcom into `local/toolchain/` |
| `dosrun` | run DOS commands headless under DOSBox-X in a directory |
| `tpcompile` | compile one TP program with a given install under DOSBox-X |
| `tpmap` | TP detailed map to names CSV (route A) |
| `tpnames` | place System's TPU blocks in an EXE; full names CSV, ENTRIES.csv, SEEDS.csv |
| `tpprobes` | build and name every probe under one TP version |
| `tpcoverage` | which System entries the probe set reaches |
| `tptiers` | name TP 6.0's System entries from 7.x by tier |
| `tpcarry` | carry 6.0 (10-23-1990) System names to 6.0 (6-11-1991) where the entry's bytes are equal |
| `tpxmatch` | name 5.5 System entries from 6.0 (10-23-1990) by identical code, at any index; list the hand candidates |
| `tpunarc` | unpack a disk set's `.ARC` archives with its own `UNPACK.COM` under DOSBox-X, CRC-checked |
| `tprtlnames` | propose names for 7.x System entries past the externals, from the BP7 RTL source |
| `tpheldout` | list and stage an install's shipped demo programs (held-out set); list library units |
| `fidimport` | import an EXE into a Ghidra project with seeds and names (MzLastPage first) |
| `fidcollisions` | list the names to keep out of the FidDb (rules 1-3) |
| `fidbuild` | build a .fidb from a Ghidra project of named libraries |
| `fidmatch` | run Function ID with only the given .fidb on an EXE; export matches |
| `fidvalidate` | score one program's matches against its truth names |
| `fidaccuracy` | pool one version's per-program scores into its done-bar result |
| `round1-build` | the whole build and score, all five versions |
| `owmap` | Open Watcom linker map to names CSV (the fixture) |
| `ghidra-headless` | analyzeHeadless with a sandbox-friendly environment |

**Ghidra steps run serially.** `fidimport`, `fidbuild`, `fidmatch` and `ghidra-headless`
share `local/ghidra-home` (Ghidra's settings and cache), so never run two at once.
Headless Ghidra exits 0 even when a script throws: every wrapper judges success by the
script's sentinel line. Exit 3 means "output already exists" in `extract`, `fidimport`,
`fidbuild`, `fidmatch`, `round1-build` and `install-toolchain`: none of them overwrite or
merge.

Tests: `uv run pytest -q` (tests that need Borland input skip when it is absent; the
Ghidra tests are marked `ghidra` and run with `-m ghidra`).
