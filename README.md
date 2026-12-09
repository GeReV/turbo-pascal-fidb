# tp-fidb

Builds a Ghidra Function ID (FID) database for Turbo Pascal, so Pascal RTL and
unit functions in real-mode DOS binaries are named automatically.

Design: see `docs/superpowers/specs/2026-12-08-tp-fidb-design.md` (§12 is the round-1
amendment) and its round-2 addendum `docs/superpowers/specs/2026-12-09-tp-fidb-round2-60-1991-design.md`.
The current measurements are in `reports/round2.md` (round 2, step 1: TP 6.0 (6-11-1991)
added); round 1's are in `reports/round1.md` (start with its Final section). The project
state is in `notes/STATE.md`.

Borland files are never committed: not the archives, binaries, TPL/TPU/EXE/MAP files, RTL
source, Ghidra projects, or `dist/*.fidb`. Everything Borland-derived lives under the
git-ignored `local/`; only names, addresses and hashes are committed, in `reports/` and
`inputs/hand-names-*.csv`.

## The database (round 2, step 1)

`dist/turbo-pascal-real-mode.fidb` (built locally, not committed) is one FidDb for the
`x86:LE:16:Real Mode` language with four libraries and 1921 functions:

| library (family/version/variant) | probes |
|---|---|
| `Turbo Pascal/6.0 (10-23-1990)/real-mode` | 9 |
| `Turbo Pascal/6.0 (6-11-1991)/real-mode` | 9 |
| `Turbo Pascal/7.0 (1992)/real-mode` | 9 |
| `Turbo Pascal/7.01/real-mode` | 9 |

Per-version files are built from the same project with the same exclusions; together they
hold exactly the combined file's functions (867 + 1054 = 1921):

| file | libraries | functions |
|---|---|---|
| `dist/turbo-pascal-6.0-real-mode.fidb` | 6.0 (10-23-1990), 6.0 (6-11-1991) | 867 |
| `dist/turbo-pascal-7-real-mode.fidb` | 7.0 (1992), 7.01 | 1054 |

```
scripts/fidbuild --project local/ghidra/tpfid4/tpfid4 --root / --exclude local/r4/exclude.tsv \
  --out dist/turbo-pascal-6.0-real-mode.fidb --units <the 6.0 units> \
  --libraries "Turbo Pascal/6.0 (10-23-1990)/real-mode,Turbo Pascal/6.0 (6-11-1991)/real-mode"
scripts/fidbuild --project local/ghidra/tpfid4/tpfid4 --root / --exclude local/r4/exclude.tsv \
  --out dist/turbo-pascal-7-real-mode.fidb --units <the 7.x units> \
  --libraries "Turbo Pascal/7.0 (1992)/real-mode,Turbo Pascal/7.01/real-mode"
```

`--units` per file is `scripts/tpheldout units --own-dir probes` over that file's versions'
probe NAMES.csv (`local/r4/lib/<slug>/*/NAMES.csv`), because a listed unit with no function
fails the build: 6.0 spells `COLORSEL`/`MSGBOX` and has no `Strings`. The exact lists are in
`reports/round2.md`. The held-out scores below were measured on the combined file only. Use
the per-version file when the target's version is known; the exclusions were computed across
all four versions, so a name kept out of one file is also kept out of the others.

Names are stored as `Unit.Name` (`System.Write`, `Crt.ClrScr`): FID keeps a bare symbol
name, so the unit goes into it. Held-out scores per version:

| version | programs | correct (single-library) | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 6.0 (10-23-1990) | 47 | 2432 (195) | 9 | 0 | 2004 | **0.0037** PASS | **0.5471** FAIL |
| 6.0 (6-11-1991) | 47 | 2431 (86) | 9 | 0 | 2002 | **0.0037** PASS | **0.5473** FAIL |
| 7.0 (1992) | 23 | 1205 (8) | 0 | 0 | 1151 | **0.0000** PASS | **0.5115** FAIL |
| 7.01 | 23 | 1213 (16) | 0 | 0 | 1143 | **0.0000** PASS | **0.5149** FAIL |

Precision passes the bar (wrong fraction at most 0.01) for every version. Recall fails the
0.80 bar: about half of the runtime functions in an unseeded target do not exist as Ghidra
functions when FID runs (see `notes/STATE.md`). The numbers are in-sample for the exclusion
rules; see the caveat in `reports/round1.md`. The 6.0 (6-11-1991) set is in-sample too: 51 of
its 52 demo sources are byte-identical to 6.0 (10-23-1990)'s (`reports/round2.md`). Rows are
functions not marked small (size at least 16 bytes or unknown). The single-library count of
6.0 (10-23-1990) fell from round 1's 1452 to 195 because most of its code now also matches
6.0 (6-11-1991): a match counts as correct when the true version is among those reported.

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
   FidDb..., choose `dist/turbo-pascal-real-mode.fidb`, then check it is ticked under
   Tools > Function ID > Choose active FidDbs... (untick the others to see only its names).
3. **Run Function ID.** Analysis > One Shot > Function ID (or re-run auto-analysis with the
   Function ID analyzer on). Matches are labelled `Unit.Name`.

`scripts/fidmatch --fidb dist/turbo-pascal-real-mode.fidb --exe TARGET.EXE --out m.csv`
does steps 1-3 in a throwaway project with only this FidDb active and writes the matches
to a CSV, which is the quickest way to see what the database names in a target.

## How it is built and scored

`scripts/round1-build` is the one driver, for all four versions (see its `--help` for every
step and refusal):

```bash
scripts/round1-build --work local/r4 --project local/ghidra/tpfid4/tpfid4 \
    --db dist/turbo-pascal-real-mode.fidb       # full run; exit 3 if any output exists
scripts/round1-build --rescore --work ... --project ... --db ...   # keep the db, rematch
```

It expects the TP installs in `local/tp/<slug>` (`scripts/tpinstall`; slugs `60-1990`,
`60-1991`, `70`, `701`), the probe builds in `local/build/<slug>/<PROBE>`
(`scripts/tpprobes <slug>`), the BP7 RTL source in `local/round1/rtl00` (made by hand: see
`notes/STATE.md`, "Inputs no committed step produces"), the 6.0 System names
`reports/names-60-1990.csv` (`scripts/tptiers`) and `reports/names-60-1991.csv`
(`scripts/tpcarry`, with the reviewed rows of `inputs/hand-names-60-1991.csv`), and the
reviewed 7.x RTL names `inputs/hand-names-7x.csv`. It writes
`reports/accuracy-<slug>.csv` and prints one `ACCURACY` line per version.

### Where each name comes from (`source` column of every names CSV)

| source | versions | meaning |
|---|---|---|
| `tpmap` | all | route A: the TPC detailed map (`/GD`) names the non-System units' routines |
| `syspas` | 7.0, 7.01 | route B: System TPU entry *k* (1-154) is the *k*-th MSDOS `external` of the BP7 `SYSTEM.PAS` |
| `rtl` | 7.0, 7.01 | System entries 155-187, named from the BP7 RTL source (PUBLIC labels or OBJ PUBDEFs), every row independently reviewed |
| `exact` | 6.0 | byte-identical to the named 7.x routine after relocation masking |
| `same-code` | 6.0 | same FID full hash as exactly one 7.x entry, the same index |
| `same-slot` | 6.0 | different code, same entry index, and called from the same source position in both versions' probes |
| `hand` | 6.0 | no 7.x counterpart; named from a Borland artifact (BP7 RTL source, EM86/EM87.OBJ PUBDEFs), reviewed, evidence in `inputs/hand-names-60.csv`. In 6.0 (6-11-1991): the 6 entries whose code differs from 1990, reviewed, evidence in `inputs/hand-names-60-1991.csv` |
| `carried` | 6.0 (6-11-1991) | the entry's masked TPU bytes equal 6.0 (10-23-1990)'s at the same index, so it takes the 1990 name (150 rows; `reports/carry-60-1991.md`) |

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
| `tprtlnames` | propose names for 7.x System entries past the externals, from the BP7 RTL source |
| `tpheldout` | list and stage an install's shipped demo programs (held-out set); list library units |
| `fidimport` | import an EXE into a Ghidra project with seeds and names (MzLastPage first) |
| `fidcollisions` | list the names to keep out of the FidDb (rules 1-3) |
| `fidbuild` | build a .fidb from a Ghidra project of named libraries |
| `fidmatch` | run Function ID with only the given .fidb on an EXE; export matches |
| `fidvalidate` | score one program's matches against its truth names |
| `fidaccuracy` | pool one version's per-program scores into its done-bar result |
| `round1-build` | the whole build and score, all four versions |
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
