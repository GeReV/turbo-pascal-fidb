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

## How accuracy is measured

The measure is Borland's own demo programs as shipped with each version, compiled with that
version: BGIDEMO, TVDEMO, the Turbo Vision guide examples and so on. None of them is a probe the
databases were built from.

Every function whose name is known from the compiler's map file is scored, except functions
shorter than 16 bytes. The results are in `data/reports/accuracy-<slug>.csv`, counted over
rows with `small=0`:

```bash
csvsql -I -d , --tables a --query "select sum(outcome='correct'), sum(outcome='wrong'),
  sum(outcome='missed') from a where small='0'" data/reports/accuracy-70.csv
```

How the outcomes are defined:

- **correct:** Function ID gave the function its true name, from a library of the program's
  version.
- **wrong:** Function ID gave a different name, or gave the true name only from another
  version's library.
- **missed:** Function ID gave no name.

Wrong fraction is wrong / (correct + wrong). Recall is correct / (correct + wrong + missed).

The one wrong row in 5.0 and the one in 5.5 are the same case. FIB8087's `System.Check8087`
gets its true name, but it is matched from the 6.0 libraries, so it is wrong only in version.
