# tp-fidb

Builds a Ghidra Function ID (FID) database for Turbo Pascal, so Pascal RTL and
unit functions in real-mode DOS binaries are named automatically.

Design: see `docs/superpowers/specs/2026-12-08-tp-fidb-design.md` (§12 is the round-1
amendment) and its round-2 addenda `docs/superpowers/specs/2026-12-09-tp-fidb-round2-60-1991-design.md`
and `docs/superpowers/specs/2026-12-09-tp-fidb-round2-55-design.md`, and round 3's
`docs/superpowers/specs/2026-12-09-tp-fidb-round3-rtl-design.md`. Round 3's measurements
are in `reports/round3-rtl.md` (round 3: RTL-source names and the prototype companion);
round 2's are in `reports/round2-55.md` (step 2, TP 5.5 added) and `reports/round2.md` (step
1, TP 6.0 (6-11-1991) added), and round 1's in `reports/round1.md` (start with its Final
section). TP 5.0 (r10; the current release, at the repo root, built in `dist/r10/`) is measured in
`reports/tp50.md`. The derived-names round (r9, the previous release, built in
`dist/r9/`) is measured in `reports/derived-names.md`. The file-routines round (r8, built in `dist/r8/`) is measured in `reports/file-routines.md`, and round 4
(cleanup; r7, built in `dist/r7/`) in `reports/round4-cleanup.md`.
The project state is in `notes/STATE.md`.

Borland files are never committed: not the archives, binaries, TPL/TPU/EXE/MAP files, RTL
source, Ghidra projects, `dist/*.fidb`, or the `.gdt` and `.json` prototype files. Everything
Borland-derived lives under the git-ignored `local/` and `dist/`, plus the 16 git-ignored
release files at the repo root; only names, addresses, hashes and reviewed rows are
committed, in `reports/` and `inputs/`.

## TP 5.0 (r10): the current release

**The 16 files at the repo root are the current release, r10** (promoted with the user's approval on 2026-12-13). They are byte-identical to the build tree `dist/r10/` (checked with `cmp`, file by file): the 14 r9 file names plus 5.0's `.gdt` and sidecar. r9 (next section) is the previous release, kept in `dist/r9/`. Measurements are in `reports/tp50.md`; the controller rulings, confirmed by the user, are in `notes/STATE.md` ("TP 5.0 result").

What r10 adds:
- **TP 5.0 as a sixth library** (`/Turbo Pascal/5.0/real-mode`, 364 functions). It joins 5.5 in the per-version file `turbo-pascal-5-real-mode.fidb` (758 functions; r9: 391).
- **Module-qualified names** for the DF48/DF87 twins (`System.DF48_DigitStr`, `System.DF87_Power10`, …; below), in every version. GetDigit is named but excluded: its two copies share a full hash.
- **The FidDb** has 2959 functions (r9: 2572).
- **A `.gdt` and a sidecar for 5.0.** The `.gdt` has 183 functions; the sidecar has 231 functions and 6 relations.

The file names follow r9's.

In the five existing versions every r9 row keeps its outcome and name (`tpattribute`: 3003 changed rows, explained, lost_correct=0); correct rises by 3–8 per version from the qualified names, and wrong is unchanged. 5.0 scores wrong fraction 0.0028 and recall 0.3921 on 13 held-out programs. The one cost is `System.E086_Entry`, now excluded in every library: it had 0 correct rows. The outside check gives 60 Function ID matches, 6 derived names and 37 prototypes, equal to r9.

r10 held-out scores (same measure as below; r9 recall in brackets):

| version | programs | correct | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.0 (new) | 13 | 356 | 1 | 0 | 551 | **0.0028** PASS | 0.3921 |
| 5.5 | 16 | 534 | 1 | 0 | 750 | **0.0019** PASS | 0.4156 (0.4145) |
| 6.0 (10-23-1990) | 47 | 2693 | 0 | 0 | 2521 | **0.0000** PASS | 0.5165 (0.5159) |
| 6.0 (6-11-1991) | 47 | 2691 | 0 | 0 | 2521 | **0.0000** PASS | 0.5163 (0.5160) |
| 7.0 (1992) | 23 | 1419 | 0 | 0 | 1274 | **0.0000** PASS | 0.5269 (0.5255) |
| 7.01 | 23 | 1428 | 0 | 0 | 1267 | **0.0000** PASS | 0.5299 (0.5285) |

sha256 of `dist/r10/`, measured with `sha256sum`:

| file | sha256 |
|---|---|
| `turbo-pascal-real-mode.fidb` | `8d791975a3c7f2cf95c8e64e46b9f6bcb6d40a47905022cc144c371f742f4c8d` |
| `turbo-pascal-5-real-mode.fidb` | `0db55f0b0989ac2f169b627575f8970861f19989a24a5148a3623dfd88d3ad2a` |
| `turbo-pascal-6.0-real-mode.fidb` | `b4fb0ae42d1e637ab1902f67e6d5921a8d631c894fb527f2a9140f34bf80ac02` |
| `turbo-pascal-7-real-mode.fidb` | `3f6a2bb098495bd64c61c8d838c6fcf1e6353bb93e4e1d73503413ae4743e431` |
| `turbo-pascal-5.0-real-mode.gdt` | `513d262870bc5671750e0f193c6a427f1f68d765ea32d3a849552cb2831411f5` |
| `turbo-pascal-5.5-real-mode.gdt` | `3119079be650d492734db1d9fee3599d9c56e4b7372c7e2db7c16727289f8126` |
| `turbo-pascal-6.0-1990-real-mode.gdt` | `cb077cae72320316f4e7708bbda27116e28a9a208f70d1caca46ed08a94008a2` |
| `turbo-pascal-6.0-1991-real-mode.gdt` | `da674c9d3328b76d1a3ee3779f070c490d99a75e856eb503283ee8e90dd0ce1f` |
| `turbo-pascal-7.0-real-mode.gdt` | `f21ce764ca6b676001f4f1b9164679b97eb3ec7858e952979c6d0b1f7db81e93` |
| `turbo-pascal-7.01-real-mode.gdt` | `9f8bf8cae2c668a633590c900c68a5a57354834f69e043eeaed20546ed86fc3f` |
| `turbo-pascal-5.0-real-mode.prototypes.json` | `a1b0965db095c924cb8fbb8ef4e377255fe6da701861b0b04319050659e6a718` |
| `turbo-pascal-5.5-real-mode.prototypes.json` | `100629e187163d6db4a727cd45e821585c062f3611070bce4b17ef9441889313` |
| `turbo-pascal-6.0-1990-real-mode.prototypes.json` | `fa77b86488c63248c92d7f00b90da94fc1547afda92b6d2947a8698afbe446b6` |
| `turbo-pascal-6.0-1991-real-mode.prototypes.json` | `9dbb85a77fae708efaaeff27a2aa725d7e95ddeb66b354a535cda5c37ddf065a` |
| `turbo-pascal-7.0-real-mode.prototypes.json` | `9c4027397dd94fbac4742033f6fe01ee5e224c841725d884565d8f05ef334840` |
| `turbo-pascal-7.01-real-mode.prototypes.json` | `c2eb519a0f5ef9abc6aa367ab6617c2ba278bc23496a09932772a064b922c3db` |

The five existing `.gdt` and sidecar files differ from r9's only in three places:
- the FidDb pairing hashes;
- `skipped.unknown`: one lower for the removed E086_Entry row, 4 higher for the DF48/DF87 rows, which have no prototype;
- the table hash.

Their functions, conventions, structures and relations are equal to r9's.

**`round1-build --hashes-only`** (new) runs steps 1–4b and exits 0 before fidbuild. Use it for exclusion pricing; a later full run with the same paths resumes from that point. It creates the `--db` directory (`dist/r10/`) and leaves it empty. Delete that directory if the build is not resumed.

## Derived names (r9): the previous release

**Until the r10 refresh, the 14 files at the repo root were this release, r9.** They are byte-identical
copies of `dist/r9/`, the build tree they come from: the root was refreshed from `dist/r9/`
and every file was checked with `cmp`. `dist/r8/` (file routines) is now the previous
release, then `dist/r7/` and `dist/r6/`. `dist/r8/`, `dist/r7/`, `dist/r6/` and the
top-level `dist/` files are unchanged. Nothing here is committed (Borland-derived).

What r9 adds (`reports/derived-names.md`):

- **Derived names.** A Function ID-named installer leads to a routine no CALL reaches.
  Seven relations ship (six in 5.5): InitTurbo's DOS set-vector calls for Int00Handler,
  Int24Handler and Int3FHandler, and its store of HeapFailure (6.0 and 7.x); FileOpen's
  store of FileClose; Crt.Initialize's set-vector call for CtrlBreak; CrtOpen's store of
  CrtReturn. They are in each sidecar's optional `relations` key, and
  `ApplyTpPrototypes.java` names the targets (step 4).
- **6.0 HeapFailure** is a reviewed name row, placed from InitTurbo's store.
- **A set-vector seed rule.** `tpnames --offset-src` also seeds a reviewed handler the RTL
  source hands to DOS (INT 21h set vector with DS = CS): Int00Handler, Int24Handler,
  Int3FHandler and Crt.CtrlBreak in every version.
- **Step 1b** also offers set-vector targets; Function ID keeps Int24Handler.

`dist/r9/` holds four FidDbs (same five libraries, 2572 functions; r8: 2562). The
per-version FidDbs hold 391 (5.5) + 981 (6.0, both releases) + 1200 (7.x, both releases).
The file names are the same as r8's.

sha256 of the root files, measured with `sha256sum`. They equal `dist/r9/`'s:

| file | sha256 |
|---|---|
| `turbo-pascal-real-mode.fidb` | `ace4776b4cfc3110a3e8444a4f989b45def93c80b9ededcfe89b56177f9e1213` |
| `turbo-pascal-5-real-mode.fidb` | `5c303fe264ab0f45be788ce42bcefac30bbf838a824329171fd5bc37fa47e8c0` |
| `turbo-pascal-6.0-real-mode.fidb` | `34992a7555e7758e85ef3dd9c000f23d2ecb2d7f888a3b0f4ed101644388e93b` |
| `turbo-pascal-7-real-mode.fidb` | `df451d4df01942834339ebb45e8758e2a54f4e17b588799ca3f20e02669f8ff7` |
| `turbo-pascal-5.5-real-mode.gdt` | `9797ddd8b907684fe11b337912f19b4ae7bbf0bf396456a789a69294711d95c1` |
| `turbo-pascal-6.0-1990-real-mode.gdt` | `91bac40509fb479259722dbe56771c88a5b5acaec7458b7b24ac169875bcd623` |
| `turbo-pascal-6.0-1991-real-mode.gdt` | `c259c122c1b2017402b337ff8327fcf20b899e78e5316a058ab609b05ed7ab9b` |
| `turbo-pascal-7.0-real-mode.gdt` | `ccce884120ea37239863fc1a074cf456c155b8922b8a48481063e792dde2dad7` |
| `turbo-pascal-7.01-real-mode.gdt` | `d1a84780a2653070013500ac0961f8d116a5c27a797a8481b4160ffb2f26ae9e` |
| `turbo-pascal-5.5-real-mode.prototypes.json` | `a052471e6ecad210d0049914453c670bcaa47c5374824fe823b9a47bfc4119e9` |
| `turbo-pascal-6.0-1990-real-mode.prototypes.json` | `06d8a8402b084ab434cbda7bb49a0599639f0de0f56386ee8516a61b8979a7aa` |
| `turbo-pascal-6.0-1991-real-mode.prototypes.json` | `229839d75a3563f82dc982a4721fd30160d52fe0a4a2aa7154897eb215febb24` |
| `turbo-pascal-7.0-real-mode.prototypes.json` | `53df2d86a66c908945bda1d5648eb7865714844f9e5dd94711f44eb19280c306` |
| `turbo-pascal-7.01-real-mode.prototypes.json` | `0bf462f81f3a6aef7db55237457dbeb64b75e816cb7ae8b3ecf3f9cee182db81` |

Held-out scores (`reports/derived-names.md`), same measure as below. These score Function ID
alone; the derived names are scored separately.

| version | programs | correct | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.5 | 16 | 531 | 1 | 0 | 749 | **0.0019** PASS | **0.4145** FAIL |
| 6.0 (10-23-1990) | 47 | 2686 | 0 | 0 | 2520 | **0.0000** PASS | **0.5159** FAIL |
| 6.0 (6-11-1991) | 47 | 2685 | 0 | 0 | 2518 | **0.0000** PASS | **0.5160** FAIL |
| 7.0 (1992) | 23 | 1411 | 0 | 0 | 1274 | **0.0000** PASS | **0.5255** FAIL |
| 7.01 | 23 | 1420 | 0 | 0 | 1267 | **0.0000** PASS | **0.5285** FAIL |

- **r8 to r9:** correct and wrong counts are unchanged in every version. `scripts/tpattribute`
  explains every one of the 610 changed rows, with `lost_correct=0`. **Recall falls only
  because the truth grew:** the new seeds add truth rows for the handlers and 6.0
  HeapFailure, and the held-out imports get no seeds, so they score as missed.
- **Derived names:**
  - Held-out: right 84 / 257 / 257 / 131 / 131, wrong 0.
  - End-to-end on 48 unnamed probe imports (step 1b, Function ID, sidecar): 138 derived,
    0 wrong.
  - Limits: 6.0 HeapFailure's right scores are self-confirming (its truth row comes from the
    same store); the Crt relations rest on one probe per slug. Where auto-analysis runs the
    main program into InitTurbo (20 of the 48 probes), its relations derived nothing in r9.
    Step 1b's `farcall` split now fixes that with the same `dist/r9` files: 194 derived
    end-to-end, 0 wrong (`reports/initturbo-split.md`).
- **Outside check** (an independent TP 6.0 program, with step 1b): 60 Function ID matches
  (r8: 59; the new one Int24Handler), 6 derived names right, 0 wrong, 37 prototypes applied
  (r8: 36; the new one FileClose).
- **Prototypes:** `.gdt` functions 184 / 227 / 228 / 235 / 235 and sidecar functions 238 /
  298 / 299 / 319 / 320, as in r8. Apply check on
  PROBEUNI: `applied=208 / 213 / 214 / 225 / 225`, equal to r8.

## File routines (r8): the previous release

**Until the r9 refresh, the 14 files at the repo root were this release, r8.** `dist/r8/`
is the build tree they were copied from, and keeps r8's bytes. It is unchanged by r9.

What r8 adds (`reports/file-routines.md`):

- **TFIO names in 5.5 and 6.0.** FileOpen and FileAppend are new reviewed name rows. In
  5.5 and 6.0, TFIO.ASM's code is linked inside the TCTL block.
- **A stored-offset seed rule.** `tpnames --offset-src` also seeds a reviewed routine that
  is reached only through a far pointer stored to memory. The RTL source must take its
  `OFFSET`. This seeds FileOpen, FileRead, FileWrite, FileWrDev and FileClose in 5.5 and
  6.0, HeapFailure in 7.x, and Crt's CrtOpen, CrtRead, CrtWrite and CrtReturn in every
  version.
- **A validator rule for DOS handle calls.** An INT 21h with a constant DOS file-handle
  function in AH counts as writing AX. With it, FileRead, FileWrite, FileWrDev and
  FileClose pass in every version.
- **A consumer script,** `ghidra_scripts/CreateTpStoredTargets.java` (step 1b below). It
  creates those routines in a user's program so that Function ID can name them.

`dist/r8/` holds four FidDbs (same five libraries, 2562 functions; r7: 2517). The
per-version FidDbs hold 389 (5.5) + 977 (6.0, both releases) + 1196 (7.x, both releases).
The FidDb and per-release file names are the same as r7's.

sha256 of the r8 files, measured with `sha256sum` when they were the root files. They
equal `dist/r8/`'s, which are unchanged:

| file | sha256 |
|---|---|
| `turbo-pascal-real-mode.fidb` | `7bf8fa04524e99babb2153440ad8c1c8499bdbd2ff128e85d217c7f721cf9672` |
| `turbo-pascal-5-real-mode.fidb` | `001a518544e36bea0a68bbbcde3bd4bb1345cbfb6f170066605fe8d27ab8ac95` |
| `turbo-pascal-6.0-real-mode.fidb` | `389ecfaf511ff806a218eaefc5e340f40ddde986a43605ec0fc7d6ef95288db8` |
| `turbo-pascal-7-real-mode.fidb` | `7ebd9f4e0477c04612b2312e554ff4907990f60707c3f68dc2bb098f67eda322` |
| `turbo-pascal-5.5-real-mode.gdt` | `d09986512e64c294598f4952f89c84df5297769ca174513c8d90d319e5e5b8e0` |
| `turbo-pascal-6.0-1990-real-mode.gdt` | `57f30913f3c9fcf154d24c125a3dcf8a6987d47dfa2d25fc43ab9022a2e5a5a3` |
| `turbo-pascal-6.0-1991-real-mode.gdt` | `e5d97147d17ceb17685ffa599960d182bd144528a64d6cfe83eb8df5d2dbc034` |
| `turbo-pascal-7.0-real-mode.gdt` | `08d88323a7e8b6464ca8e3be8318205096168f1575890f72c23258a9c92ccd46` |
| `turbo-pascal-7.01-real-mode.gdt` | `3fcccf2c7400db9c6419feea4c76ff65a665dafc2ecdcf30044b718ac21d0569` |
| `turbo-pascal-5.5-real-mode.prototypes.json` | `aaa454fcda59e66d1a65124e4f5614eb5448b084b97afd5bc8b5029da9ccbe9b` |
| `turbo-pascal-6.0-1990-real-mode.prototypes.json` | `8dcae030641ec9c5dee47c4895f35fda734abed919f12383af591dff05ac139e` |
| `turbo-pascal-6.0-1991-real-mode.prototypes.json` | `0b16df34005ee714f7813e07bfbb7ab0aa4d60156882f6e43f9d62f1cb05d92c` |
| `turbo-pascal-7.0-real-mode.prototypes.json` | `27ee9d61b4393168b71b8a0c314b718661db637f019b77e7b5d07bc909131549` |
| `turbo-pascal-7.01-real-mode.prototypes.json` | `18aadbbec9bd2538eebc666b9cd441e99edb594576aa92f8a91fe3bc14fbc817` |

Held-out scores (`reports/file-routines.md`), same measure as below:

| version | programs | correct | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.5 | 16 | 531 | 1 | 0 | 691 | **0.0019** PASS | **0.4342** FAIL |
| 6.0 (10-23-1990) | 47 | 2686 | 0 | 0 | 2321 | **0.0000** PASS | **0.5364** FAIL |
| 6.0 (6-11-1991) | 47 | 2685 | 0 | 0 | 2319 | **0.0000** PASS | **0.5366** FAIL |
| 7.0 (1992) | 23 | 1411 | 0 | 0 | 1197 | **0.0000** PASS | **0.5410** FAIL |
| 7.01 | 23 | 1420 | 0 | 0 | 1190 | **0.0000** PASS | **0.5441** FAIL |

- **r7 to r8:** no wrong fraction moved. `scripts/tpattribute` explains every one of the
  927 changed rows, with `lost_correct=0`.
  - **Why recall falls:** the new seeds also add truth rows for the stored-offset routines.
    The held-out imports get no seeds, so most of those routines have no function there and
    score as missed. Step 1b is the consumer-side answer.
- **Outside check** (an independent TP 6.0 program):
  - Unseeded: 50 matches (r7: 49). The new one is Crt.CrtRead; none is wrong.
  - With step 1b: 59 matches, none wrong. The 9 new ones are FileOpen, FileAppend,
    FileRead, FileWrite, FileWrDev, CrtOpen, CrtWrite, WriteString and DirectWrite.
  - Prototypes applied with the 6.0 (1990) sidecar: 30 unseeded, 36 with step 1b.
- **Prototypes:**
  - Validated / failed per slug: 238/20, 298/21, 299/21, 319/20, 320/20 (5.5, 6.0 1990,
    6.0 1991, 7.0, 7.01).
  - `.gdt` functions: 184 / 227 / 228 / 235 / 235. Sidecar functions: 238 / 298 / 299 /
    319 / 320.
  - Apply check on PROBEUNI: `applied=208 / 213 / 214 / 225 / 225`.
  - 7.0 end-to-end on an unnamed import: `applied=145`.

## Round 4 (r7): two releases back

**Until the r8 refresh, the 14 files at the repo root were this release** (round 4 with its
follow-up). `dist/r7/` is the build tree they were copied from, and `dist/r6/` was the
previous release. The top-level `dist/` files and `dist/r6/` are unchanged by round 4. Nothing here is
committed (Borland-derived).

`dist/r7/` holds four FidDbs (same five libraries, 2517 functions; round 3: 2481) and, per
release, a `.gdt` and a prototype sidecar.

**Where the files live.** r7 was the 14 files at the repo root (git-ignored, like
`dist/`), copied byte-identical from `dist/r7/` with `cpsure`. They have since been replaced
by r8's, then r9's. `dist/r7/` keeps r7's bytes. Every sha256 below was measured with `sha256sum dist/r7/*` after the
round-4 follow-up rebuild (`reports/round4-cleanup.md`, "Consumer feedback"), which replaced
the 10 `.gdt` and sidecar files; the 4 FidDbs are unchanged:

| file | sha256 |
|---|---|
| `dist/r7/turbo-pascal-real-mode.fidb` | `766f71a2c9b98fc8006601bbe9666082b5f0c08ba39e6e95316465a34a7f9e85` |
| `dist/r7/turbo-pascal-5-real-mode.fidb` | `ef93e8e4ad71771e2f5f885d0a917692a7f939126d2ee1ba4353e26092868397` |
| `dist/r7/turbo-pascal-6.0-real-mode.fidb` | `864c917ed16dddafc8bf81580fc59529e47d651cab8b704961579b2dac892710` |
| `dist/r7/turbo-pascal-7-real-mode.fidb` | `05aa68a11fccabe10f3acde4668fe7c181c1d28af91547e8c0032c325533b181` |
| `dist/r7/turbo-pascal-5.5-real-mode.gdt` | `13e6835580e9a065299316f1ce3a6c6115400d9f4355228d741f4d80dfdb301a` |
| `dist/r7/turbo-pascal-6.0-1990-real-mode.gdt` | `6f0ec6ab2e619c13c5de3671ec135b74ebcba26f2ddb4ac2048c78bac0bc7092` |
| `dist/r7/turbo-pascal-6.0-1991-real-mode.gdt` | `ccc6b68a3218096b6e08b2af8a98882cbe269231f884085e0a6985fbf8582cab` |
| `dist/r7/turbo-pascal-7.0-real-mode.gdt` | `0ee1ad64961353c84cf4d696f357a8a9766da405b2de5a9d326cf126a21dab42` |
| `dist/r7/turbo-pascal-7.01-real-mode.gdt` | `c5fdd2f6074d383b0607f0484dfb05f118f8456abadd94dcac0a04a66ff6d172` |
| `dist/r7/turbo-pascal-5.5-real-mode.prototypes.json` | `bfa311889621e274233159d1c8af6bae624f6c5ab104dfcfad92ef6bc64c3853` |
| `dist/r7/turbo-pascal-6.0-1990-real-mode.prototypes.json` | `651796ab7aa9e934ce899d6ec2566925b12147a01719082ba23d6560118f9a31` |
| `dist/r7/turbo-pascal-6.0-1991-real-mode.prototypes.json` | `daa15175d3e4a6dd641d9a67191b97780a483379668b2dc1b57818974b7ba661` |
| `dist/r7/turbo-pascal-7.0-real-mode.prototypes.json` | `d2912e004219ddac93c95d41b9d29c1c3e53398fb7716c097246f5b82b9695a0` |
| `dist/r7/turbo-pascal-7.01-real-mode.prototypes.json` | `43da5ccefe5a467608ccf183c303af3af1df4c5fea2624f74e110a8adaaa70be` |

The per-version FidDbs hold 374 (5.5) + 953 (6.0, both releases) + 1190 (7.x, both releases)
= 2517 functions. The FidDb names are unchanged from round 3.

**Per-release file names changed.** The stems come from `protos.RELEASE_STEMS`
(`turbo-pascal-<R>-real-mode`, with `<R>` = `5.5`, `6.0-1990`, `6.0-1991`, `7.0`, `7.01`):

| round 3 (`dist/r6/`) | round 4 (`dist/r7/`) |
|---|---|
| `TP-RTL-<slug>.gdt` | `<stem>.gdt` |
| `prototypes-<slug>.json` | `<stem>.prototypes.json` |

(`<slug>` is `55`, `60-1990`, `60-1991`, `70`, `701`.) On this branch `ApplyTpPrototypes.java`
refuses the old names, so the `dist/r6/` sidecars need the round-3 script, at commit `87e9ced`.

Held-out scores (`reports/round4-cleanup.md`), same measure as round 3's table below:

| version | programs | correct (single-library) | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.5 | 16 | 512 | 1 | 0 | 574 | **0.0019** PASS | **0.4710** FAIL |
| 6.0 (10-23-1990) | 47 | 2665 | 0 | 0 | 2016 | **0.0000** PASS | **0.5693** FAIL |
| 6.0 (6-11-1991) | 47 | 2664 | 0 | 0 | 2014 | **0.0000** PASS | **0.5695** FAIL |
| 7.0 (1992) | 23 | 1403 | 0 | 0 | 1150 | **0.0000** PASS | **0.5495** FAIL |
| 7.01 | 23 | 1412 | 0 | 0 | 1143 | **0.0000** PASS | **0.5526** FAIL |

- **r6 to r7:** 5.5 and 7.x are unchanged (accuracy). Each 6.0 release goes from a wrong fraction of
  0.0034 to 0: 9 rows wrong to correct (Drivers.PrintStr and Memory.SetMemTop), from the new
  probe PROBETVX, which gives 6.0 its own records for both names. Exclusions are the same 87.
  `scripts/tpattribute` explains every one of the 32 changed rows.
- **Outside check:** on an independent TP 6.0 program, r7 matches exactly what r6 does (49
  matches, no disagreeing name).
- **Prototypes** (after the round-4 follow-up, `reports/round4-cleanup.md`, "Consumer
  feedback"): validated / failed per slug 230/20, 290/21, 291/21, 312/24, 313/24 (5.5,
  6.0 1990, 6.0 1991, 7.0, 7.01). `.gdt` functions 176 / 219 / 220 / 228 / 228; sidecar
  functions 230 / 290 / 291 / 312 / 313. Apply check on PROBEUNI `applied=200 / 205 / 206 /
  218 / 218`; 7.0 end-to-end on an unnamed import `applied=144`.
- **The `.gdt` base-name rule stays** (measured in round 4): a definition is left out when
  another FID name of the library shares its base name.

The rest of this README describes the round-3 database in `dist/r6/` (three releases back)
unless a step says otherwise. The apply instructions use the current (r9) file names.

## The database (round 3, `dist/r6/`)

`dist/r6/turbo-pascal-real-mode.fidb` (built locally, not committed) is one FidDb for the
`x86:LE:16:Real Mode` language with five libraries and 2481 functions:

| library (family/version/variant) | probes |
|---|---|
| `Turbo Pascal/5.5/real-mode` | 8 (no PROBETV: 5.5 has no Turbo Vision) |
| `Turbo Pascal/6.0 (10-23-1990)/real-mode` | 9 |
| `Turbo Pascal/6.0 (6-11-1991)/real-mode` | 9 |
| `Turbo Pascal/7.0 (1992)/real-mode` | 9 |
| `Turbo Pascal/7.01/real-mode` | 9 |

Per-version files are built from the same project with the same exclusions; together they
hold exactly the combined file's functions (374 + 935 + 1172 = 2481):

| file | libraries | functions |
|---|---|---|
| `dist/r6/turbo-pascal-5-real-mode.fidb` | 5.5 (5.0 joins it in a later step) | 374 |
| `dist/r6/turbo-pascal-6.0-real-mode.fidb` | 6.0 (10-23-1990), 6.0 (6-11-1991) | 935 |
| `dist/r6/turbo-pascal-7-real-mode.fidb` | 7.0 (1992), 7.01 | 1172 |

### The `dist/r6/` files

Every round-3 output, with its sha256 (`sha256sum dist/r6/*`). The prototype files are per
version slug: `55` = 5.5, `60-1990` = 6.0 (10-23-1990), `60-1991` = 6.0 (6-11-1991), `70` =
7.0 (1992), `701` = 7.01.

| file | sha256 |
|---|---|
| `dist/r6/turbo-pascal-real-mode.fidb` | `f14ca80a497dc46791fe358d0368236ddcba7ad2f0b45297b6b2cfe4e4d8c269` |
| `dist/r6/turbo-pascal-5-real-mode.fidb` | `c1bb3f5818c3b7646912cbc3c104a5594e7f4901c2b8e47ef7489ff59f65f856` |
| `dist/r6/turbo-pascal-6.0-real-mode.fidb` | `8f7ffb2a75d6ed99d38b99b696917e28032eae50b33bb7914b2a080359fc3683` |
| `dist/r6/turbo-pascal-7-real-mode.fidb` | `20e29fb6ad1b01383d7df6c7cb710b9eb740a6461551f4e953c7ad0e8dd0342a` |
| `dist/r6/TP-RTL-55.gdt` | `305b553cf21fb03e765875a437268e28ec458ad5290e645ca73bf6405a1c8397` |
| `dist/r6/TP-RTL-60-1990.gdt` | `d6c00a11bf455a4340dace93a4104f46c8ff4148653f15412869ac0ca646e8cc` |
| `dist/r6/TP-RTL-60-1991.gdt` | `35862a9b3b5371afbd50617233f9890740569c05829c80a4122e9d30d8b5cb2c` |
| `dist/r6/TP-RTL-70.gdt` | `0c103405b484de447430f959634ba32de776fc1c68b3fddc25f20b8f994955c8` |
| `dist/r6/TP-RTL-701.gdt` | `c28f0bc75a670ba4c8c8f5c54c49be85e05bcf1e4c9364d942a77daa34f7a567` |
| `dist/r6/prototypes-55.json` | `200dab7aad7262d86235d6fc2e4977d01825960a198d7b2edde4c85df0456b70` |
| `dist/r6/prototypes-60-1990.json` | `76d58a5e5b8e95f5ed04a3ed32103fadc29318ea26df07996f1f6d088e54cb3f` |
| `dist/r6/prototypes-60-1991.json` | `f0503d4258ae66124b23c601f7acc0dbc86dec3fcb94e0483bf4ffb0103bfe64` |
| `dist/r6/prototypes-70.json` | `00e549682dc0a8431310c55642e573bbbc1517b96688e81aa5cb7f2498cb203f` |
| `dist/r6/prototypes-701.json` | `cac6dbd31669a9e01b45c1357c5239afbf3f9aea79cc41c8b5d3be67db6cccf0` |

**The `dist/r6/` files are not yet promoted: until the user promotes them, they live in
`dist/r6/`.** The top-level `dist/*.fidb` files are still round 2 step 1's four-library build
(`reports/round2.md`: combined 1921, 6.0 867, 7 1054), and `dist/r5/` holds round 2 step 2's
(2193 functions); neither was touched. The user decides when the `dist/r6/` files replace
them.

```
scripts/fidbuild --project local/ghidra/tpfid6/tpfid6 --root / --exclude local/r6/exclude.tsv \
  --out dist/r6/turbo-pascal-5-real-mode.fidb --units <the 5.5 units> \
  --libraries "Turbo Pascal/5.5/real-mode"
scripts/fidbuild --project local/ghidra/tpfid6/tpfid6 --root / --exclude local/r6/exclude.tsv \
  --out dist/r6/turbo-pascal-6.0-real-mode.fidb --units <the 6.0 units> \
  --libraries "Turbo Pascal/6.0 (10-23-1990)/real-mode,Turbo Pascal/6.0 (6-11-1991)/real-mode"
scripts/fidbuild --project local/ghidra/tpfid6/tpfid6 --root / --exclude local/r6/exclude.tsv \
  --out dist/r6/turbo-pascal-7-real-mode.fidb --units <the 7.x units> \
  --libraries "Turbo Pascal/7.0 (1992)/real-mode,Turbo Pascal/7.01/real-mode"
```

`--units` per file is `scripts/tpheldout units --own-dir probes` over that file's versions'
probe NAMES.csv (`local/r6/lib/<slug>/*/NAMES.csv`), because a listed unit with no function
fails the build: 6.0 spells `COLORSEL`/`MSGBOX` and has no `Strings`, and 5.5 has no Turbo
Vision units. The lists are the same as round 2's (`reports/round2-55.md`). The held-out
scores below were measured on the combined file only. Use the per-version file when the
target's version is known; the exclusions were computed across all five versions, so a name
kept out of one file is also kept out of the others.

Names are stored as `Unit.Name` (`System.Write`, `Crt.ClrScr`): FID keeps a bare symbol
name, so the unit goes into it. Held-out scores per version (`reports/round3-rtl.md`):

| version | programs | correct (single-library) | wrong | false pos. | missed | wrong fraction | recall |
|---|---|---|---|---|---|---|---|
| 5.5 | 16 | 512 (212) | 1 | 0 | 574 | **0.0019** PASS | **0.4710** FAIL |
| 6.0 (10-23-1990) | 47 | 2656 (233) | 9 | 0 | 2016 | **0.0034** PASS | **0.5674** FAIL |
| 6.0 (6-11-1991) | 47 | 2655 (86) | 9 | 0 | 2014 | **0.0034** PASS | **0.5676** FAIL |
| 7.0 (1992) | 23 | 1403 (7) | 0 | 0 | 1150 | **0.0000** PASS | **0.5495** FAIL |
| 7.01 | 23 | 1412 (18) | 0 | 0 | 1143 | **0.0000** PASS | **0.5526** FAIL |

Precision passes the bar (wrong fraction at most 0.01) for every version. Recall fails the
0.80 bar: about half of the runtime functions in an unseeded target do not exist as Ghidra
functions when FID runs (see `notes/STATE.md`). The numbers are in-sample for the exclusion
rules; see the caveat in `reports/round1.md`. The 6.0 (6-11-1991) set is in-sample too: 51 of
its 52 demo sources are byte-identical to 6.0 (10-23-1990)'s (`reports/round2.md`). Rows are
functions not marked small (size at least 16 bytes or unknown). A match counts as correct when
the true version is among those reported.

- **Against round 2** (recall 0.4320 / 0.5467 / 0.5468 / 0.5106 / 0.5140), recall rises in
  every version and no round-2 correct row is lost. The round-3 names also entered the
  held-out truth, so on round-2 truth rows alone the gain is +11 / +25 / +25 / +52 / +52
  (5.5, 6.0 1990, 6.0 1991, 7.0, 7.01). The wrong rows are round 2's.
- **5.5** is scored on its own demos (24 programs, 16 scored, 8 skipped for a missing `.OBJ`),
  with the units of its own library only: its demos ship their own `Objects`/`Drivers` units,
  which are program code there. Its one wrong row (FIB8087 Check8087) is the right name with
  only the 6.0 libraries reported.
- **Outside check.** On an independent TP 6.0 program that no input was built from, the
  combined r6 file gives 49 matches against r5's 37: 12 more names that a separate hand
  analysis had decided, all agreeing, and no name that disagrees with an expected one.

### The prototype companion (`.gdt` and sidecar)

A FidDb gives a matched routine a name only. Round 3 adds its prototype, from the routine's
interface text and RTL source, reviewed row by row (`reports/prototypes-<slug>.csv`) and
validated against the compiled probes (`scripts/tpprotos validate`): every return pops the
row's parameter bytes, register inputs are live and outputs written. Only validated rows go
into the artifacts.

| slug | validated rows | `TP-RTL-<slug>.gdt` functions (r6 names) | `prototypes-<slug>.json` functions (r6 names) |
|---|---|---|---|
| 55 | 201 | 164 | 201 |
| 60-1990 | 254 | 202 | 254 |
| 60-1991 | 255 | 203 | 255 |
| 70 | 233 | 176 | 233 |
| 701 | 233 | 176 | 233 |

**The sidecar is authoritative.** It carries every validated row with its exact storage. The
`.gdt` holds only what Ghidra's stock 16-bit conventions (`__stdcall16far`/`__stdcall16near`)
can express, so it leaves out:

- register-convention routines (values in registers, no stack frame);
- Real48 results in DX:BX:AX: under `__stdcall16far` Ghidra turns such a return into a
  hidden return-storage pointer;
- 4-byte stack parameters at offsets that are 2 mod 4: Ghidra aligns a 4-byte parameter to
  4 (counted from the first parameter), although TP packs parameters on 2-byte boundaries;
- routines whose base name (after the last `.`) another unit's routine shares, because
  Ghidra's apply by name ignores the unit (see "Using it in Ghidra", step 4).

The sidecar adds three calling conventions per version, installed as compiler-spec
extensions: `tp_real48` (DX:BX:AX in and out, far), `tp_reg_far` and `tp_reg_near` (register
routines, with the right return-address size, so callers count the stack correctly). Each
`.gdt` and sidecar records the sha256 of the combined FidDb and of its version's file.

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

   **Step 1b (optional): create the stored-pointer routines before Function ID.** Some
   runtime routines are never called: only their far pointer is stored (the text-file
   open/read/write/flush/close procedures, Crt's text-file driver, HeapError). Auto-analysis
   makes no function there, so Function ID cannot name them.
   `ghidra_scripts/CreateTpStoredTargets.java` finds those targets in the bytes and creates
   each as a tentative function. It also finds the interrupt handlers the runtime hands to
   DOS (an INT 21h set-vector with DS = CS; `setvec` lines in its log). It then asks
   Function ID itself, and keeps only the functions it matches to a single name; every
   other candidate is removed again. The near-call targets inside kept functions are
   handled the same way.
   - **Far-call splits (`farcall`).** It also splits out a direct far call's target that lies
     inside another function's body. This is how auto-analysis loses `System.InitTurbo` in
     20 of the 48 probes (`reports/initturbo-split.md`): `entry` falls through the closing
     call to `Halt` into the padding before System. When the padding is odd, a junk
     instruction crosses the block boundary and swallows InitTurbo's first instruction.
   - The target counts only when it is either an instruction start other than that
     function's entry, or inside an instruction that starts in another memory block. A target
     inside an instruction of its own block is never a candidate.
   - In the second case the straddling instruction must start in the containing function's
     body. A function this script created is never split.
   - The script clears the straddling instruction, creates the function and trims the
     containing body. If Function ID does not name the new function, or on a failure, a
     cancel or `--undo`, the script removes the split function and its code. It then
     disassembles the straddling instruction again, puts back the bookmarks its bytes carried
     (the "conflicting instruction" error included), and restores the containing body.
     References that analysis had added from the straddling instruction are not restored (the
     probes have none). Kept splits keep their undo record in the program's property map
     `TP stored target split`.

   Run it after auto-analysis and before step 3, in the same headless run as the import or
   afterwards with `-process`:

   ```bash
   scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
       -scriptPath ghidra_scripts \
       -postScript CreateTpStoredTargets.java --fidb FIDDB.fidb
   ```

   - `--fidb FILE` uses that file, as the only active FidDb, for the check alone; the
     FidDb preferences are put back afterwards. Without it, the script uses the FidDbs that
     are already active. Pass the combined FidDb of the current release:
     `turbo-pascal-real-mode.fidb` at the repo root (= `dist/r10/`).
   - `--dry-run` lists the first round's candidates and changes nothing.
   - `--undo` removes every function it created (kept or, after a failure, tentative), with
     its bookmark. The instructions disassembled for them stay, except at a far-call split,
     which is restored exactly.
   - The kept functions stay unnamed until Function ID runs. They carry the function tag
     `TP_STORED_TARGET` and an Analysis bookmark in the category `TP stored target`.
   - The log must contain `CREATETPSTOREDTARGETS OK`. Its line also counts
     `farcall_candidates`, `farcall_kept`, `farcall_removed` and `farcall_deferred`; the
     `--undo` line counts `farcall_restored`.
   - **Limits:** it only creates what Function ID can name. FileClose is too small for
     Function ID's score threshold (9 code units). HeapFailure, CrtReturn and the handlers
     other than Int24Handler have no record. Step 4's sidecar (the repo root files) creates
     and names them from their installers (derived names).
   - The script header explains the rule and why the Function ID guard was chosen. Measured
     results are in `reports/file-routines.md`.
2. **Attach the database.** In the CodeBrowser: Tools > Function ID > Attach existing
   FidDb..., choose `turbo-pascal-real-mode.fidb` or a per-version file at the repo root
   (the current release, byte-identical to `dist/r10/`, see "TP 5.0 (r10)"). The
   previous releases are in `dist/r9/`, `dist/r8/`, `dist/r7/` and `dist/r6/`. Do not mix generations: attach files
   of one release only, and use step 4's files of the same release. Then
   check it is ticked
   under Tools > Function ID > Choose active FidDbs... (untick the others to see only its
   names).
3. **Run Function ID.** Analysis > One Shot > Function ID (or re-run auto-analysis with the
   Function ID analyzer on). Matches are labelled `Unit.Name`.
4. **Apply the prototypes (optional), after Function ID.** Pick the files of the target's
   release. Names below are the current ones (the repo root, = `dist/r10/`, which adds `<R>` = `5.0`;
   `dist/r9/`, `dist/r8/` and `dist/r7/` use the same names): `<stem>.gdt` and `<stem>.prototypes.json`, with `<stem>` =
   `turbo-pascal-<R>-real-mode` (see "Round 4").
   The round-3 files in `dist/r6/` are `TP-RTL-<slug>.gdt` and `prototypes-<slug>.json`;
   this branch's `ApplyTpPrototypes.java` refuses those names, so apply an `r6` sidecar with
   the round-3 script (commit `87e9ced`). Use one of the two:
   - **The `.gdt`:** in the Data Type Manager, open `<stem>.gdt` from the repo root (Open File
     Archive...), then apply its function types by name (right-click the archive > Apply
     Function Data Types). The definitions are in `/TP-RTL/<version>/<Unit>/<Name>`.
     **Base names two units share are left out** of the `.gdt`. The by-name apply compares a
     definition's `<Name>` with only the part of a function's name after its last `.`, so
     the unit is ignored. This was read from Ghidra's `ApplyFunctionDataTypesCmd` source and
     not tested here. So a definition is left out when another FID name of the library has
     the same base name: Graph/Graph3 Arc and Circle, and Drivers/Graph3 ClearScreen (4 in
     5.5, 6 in each 6.0 and each 7.x; 7.x has Graph3 rows since the round-4 follow-up
     carries its interface from 6.0). Use the sidecar for those; it matches the full
     `Unit.Name` and keeps them.
   - **The sidecar (authoritative, more rows):** run `ghidra_scripts/ApplyTpPrototypes.java`
     on the program, with the project closed in the GUI:

     ```bash
     scripts/ghidra-headless PROJECT_DIR PROJECT_NAME -process TARGET.EXE -noanalysis \
         -scriptPath ghidra_scripts \
         -postScript ApplyTpPrototypes.java <stem>.prototypes.json LEDGER.csv [SOURCETYPE]
     ```

     SOURCETYPE is `AI` (the default), `IMPORTED`, `USER_DEFINED` or `ANALYSIS`. The script
     matches a function by its full name `Unit.Name`, installs the sidecar's conventions,
     sets every parameter at its exact storage, reads each function back, and writes LEDGER
     (which must not exist). It is one transaction: any failure rolls everything back. The
     log must contain `APPLYTPPROTOTYPES OK applied=<n> skipped=<m> conventions=<c>/<t>
     relations=<r> derived=<d> derived_skipped=<s>` (`USAGE:`, `REFUSED:` or `FAILED:` mean
     nothing changed). A name absent from the target is skipped and ledgered.
     A sidecar with a `relations` list (r9 on: the repo root files) also names the routines no CALL
     reaches, from the FID-named routine that installs them: the interrupt handlers it hands
     to DOS and the routines whose far pointer it stores (Int00/24/3FHandler, HeapFailure,
     Crt.CtrlBreak, FileClose, Crt.CrtReturn). Each is created if needed, named with
     SOURCETYPE, tagged `TP_DERIVED` and bookmarked (category `TP derived name`), before the
     prototypes are applied; a target the user already named is left alone. The script
     header gives every rule. `--list SIDECAR.json` instead of the two arguments lists what
     is applied, read-only.

     Some setups run Ghidra scripts only from a packaged user-script directory (for example
     a bridge whose `run_script` accepts nothing else). For those, copy
     `ApplyTpPrototypes.java` into a package folder of such a directory and add the matching
     `package` line as its first line: in `<script dir>/tpfidb/`, the line is
     `package tpfidb;`, and the script is then run as `tpfidb/ApplyTpPrototypes.java`. The
     script's arguments, log lines and ledger are unchanged.

   The sidecar carries every validated row; the `.gdt` only the rows stock Ghidra can express
   (see "The prototype companion" above for what it leaves out and why).

`scripts/fidmatch --fidb dist/r6/turbo-pascal-real-mode.fidb --exe TARGET.EXE --out m.csv`
does steps 1-3 in a throwaway project with only this FidDb active and writes the matches
to a CSV, which is the quickest way to see what the database names in a target.

## How it is built and scored

`scripts/round1-build` is the one driver, for all five versions (see its `--help` for every
step and refusal):

```bash
timeout 28800 scripts/round1-build --work local/r6 --project local/ghidra/tpfid6/tpfid6 \
    --db dist/r6/turbo-pascal-real-mode.fidb    # full run; exit 3 if any output exists
scripts/round1-build --rescore --work ... --project ... --db ...   # keep the db, rematch
```

It expects the TP installs in `local/tp/<slug>` (`scripts/tpinstall`; slugs `55`, `60-1990`,
`60-1991`, `70`, `701`), the probe builds in `local/build/<slug>/<PROBE>`
(`scripts/tpprobes <slug>`), the BP7 RTL source in `local/round1/rtl00` (made by hand: see
`notes/STATE.md`, "Inputs no committed step produces"), the 5.5 and 6.0 System names
`reports/names-55.csv` (`scripts/tpxmatch`, with the reviewed rows of
`inputs/hand-names-55.csv`), `reports/names-60-1990.csv` (`scripts/tptiers`) and
`reports/names-60-1991.csv` (`scripts/tpcarry`, with the reviewed rows of
`inputs/hand-names-60-1991.csv`), the reviewed 7.x RTL names `inputs/hand-names-7x.csv`,
and the reviewed RTL-source rows `inputs/rtl-names-<slug>.csv` of every version (it refuses
to start without them; they need the host `ndisasm`). It writes `reports/accuracy-<slug>.csv` and prints one `ACCURACY` line per version.

It refuses (exit 1) while the headless Ghidra preferences (`local/ghidra-home`) register a
user FidDb (a non-blank `FID.USER.ADDED`), checked at the start and before every Ghidra step:
Function ID would apply that database's names during import and the library would silently
lose them (round 2 step 2's discarded first run, `reports/round2-55.md`). Since round 4 the
check lives in `scripts/ghidra-headless`, so every Ghidra run has it; run it alone with
`scripts/ghidra-headless --check-prefs`.

After each rebuild, `scripts/tpattribute --base <commit> --causes <csv>` compares every
accuracy row with the previous round's and exits 1 while any changed row has no cause listed
in the causes CSV, a correct row is lost (even with a cause), or a cause names no changed
row. `tests/test_hygiene.py` scans `inputs/`, `reports/`, `notes/` and `README.md` for
instruction transcripts: a mnemonic with its operands (x86 and x87), or a run of them. It
does not check for home paths or other leaks.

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

**TP 5.0 install.** The same way: disk 3 holds five `.ARC` archives (BGI, DEMOS, DOC,
MCALC, TURBO3) and `UNPACK.COM`. From the manifest archive
`Borland Turbo Pascal 5.0 (5.25-360k).7z`:

```bash
scripts/manifest check --dir DIR
scripts/extract "DIR/Borland Turbo Pascal 5.0 (5.25-360k).7z" local/extract/50
timeout 1800 scripts/tpunarc --from local/extract/50 --out local/extract/50-arc
scripts/tpinstall --from local/extract/50 --from local/extract/50-arc --out local/tp/50
```

Expected: `UNARCED …: 5 archives, 61 files` and `INSTALLED local/tp/50: 84 files`. No
`--skip` is needed. The nested `BGIEXAMP.ARC` (69 one-routine Graph examples) is deliberately
left packed, so it stays out of the held-out set (see `notes/STATE.md`).

**TP 5.0 RTL-source rows** (`inputs/rtl-names-50.csv`). These rows are made the 5.5 way, with one addition: **`--content-map` on tpalign System and on tpsrcnames is load-bearing.**
- 5.0's block 13 (DF48) has no named entry, so only its code maps it.
- Without the flag, Real2Str, Real2Dec and Times10 are not proposed. Fidcollisions then drops Real2Str and Real2Dec from every existing library, which loses 26 correct held-out rows.

```bash
A=local/r10/align-cm; B=local/build/50/PROBEUNI
scripts/tpalign --slug 50 --unit Crt --exe $B/PROBEUNI.EXE --map $B/PROBEUNI.MAP \
    --names $B/NAMES.csv --rtl local/round1/rtl00 --out $A/50-Crt.csv
scripts/tpalign --slug 50 --unit System --tpl local/tp/50/TURBO.TPL --rtl local/round1/rtl00 \
    --names-csv reports/names-50.csv --content-map --out $A/50-System.csv
scripts/tpsrcnames --slug 50 --content-map --qualify-twins --align $A/50-Crt.csv --align $A/50-System.csv \
    --align $A/50-System-TFIO.csv --names-csv reports/names-50.csv \
    --rtl-names inputs/hand-names-7x.csv --existing $B/NAMES.csv --exe $B/PROBEUNI.EXE \
    --map $B/PROBEUNI.MAP --tpl local/tp/50/TURBO.TPL --rtl local/round1/rtl00 \
    --known $TMPDIR/r10known.txt --other 55 --other 60-1990 --other 60-1991 --other 70 \
    --other 701 --dump-dir $TMPDIR/r10dump/50 --out $TMPDIR/rtl-names-50.csv
```

**Expected output.**
- tpalign System prints `content-mapped block 13: DF48 (content fit: 0000 Real2Str, 0183 Str2Real)`. The System run also writes `50-System-TFIO.csv`, the TFIO insert from `inputs/align-inserts.csv`.
- The quarantine and insert rows for slug 50 are already in `inputs/align-quarantine.csv` and `inputs/align-inserts.csv`.

**Module-qualified names (`--qualify-twins`; user decision 2026-12-12, TP 5.0 spec addendum).** A label spelled the same in two linked modules used to be proposed in neither. With the flag, each copy is named `<MODULE>_<label>`.
- The case is `GetDigit`, `DigitStr` and `Power10`, which are in both DF48.ASM and DF87.ASM. They become `System.DF48_GetDigit`, `System.DF87_GetDigit`, and so on.
- Each copy must still pass the usual placement rules and clash checks.
- The scope over all six versions is `reports/twin-labels.csv`: 36 copies, those three labels in every version, all proposed. tpsrcnames writes this report with `--twins-out`.
- Every `inputs/rtl-names-<slug>.csv` holds the 6 qualified rows, appended for the independent review and now `controller+review` (36/36 confirmed). `tests/test_srcnames.py::test_real_tpsrcnames_batches` regenerates all six batches with the flag.

**`--known`.** It lists every version's existing System and Crt names, one per line. The 5.0 run's list had 278 names:
- every `reports/names-*.csv`;
- the reviewed `inputs/rtl-names-*.csv` rows;
- the reviewed rows of `inputs/hand-names-7x.csv`;
- every PROBEUNI `NAMES.csv`;
- the MSDOS externals of rtl00/rtl01.

It only affects which alias is chosen.

**Comparing with the committed batch.** tpsrcnames refuses to overwrite a batch that holds reviewed rows, so write to a scratch file and compare.
- The scratch batch has the committed rows (same unit, address and name): the 60 reviewed rows and the 6 module-qualified rows (`--qualify-twins`, below). It also has `Str2Real` (`entry:144`), which is committed too since the user reversed ruling 10 (`notes/STATE.md`, "TP 5.0 result").
- In the evidence text, only the dump directory differs.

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
| `rtlsrc` | all (round 3) | a code label of the version's RTL source (or a CRT.PAS procedure heading) placed in the compiled code by `scripts/tpalign`, every row independently reviewed (`inputs/rtl-names-<slug>.csv`); named and seeded only at the target of a near CALL in its own segment, named without a seed where a function already starts, otherwise skipped |

### Names kept out of the database (`scripts/fidcollisions`)

FID cannot tell apart two functions with one full hash, so a name is excluded when:
1. another version's probes hold its hash under another name, or unnamed (a rename such as
   TV 1.0 FreeBufMem = TV 2.0 DisposeCache);
2. it is a unit initialization block (`Unit.@init`): a precaution with no measured case (the
   case it was added for was a truth bug), kept by ruling; it costs about 18 / 10 / 10
   correct rows (6.0 / 7.0 / 7.01);
3. a probe of its own version holds its hash on an unnamed function (round 2's 7.x InOutProc,
   whose twin FlushProc round 3 named);
4. differently named functions share one hash in one library, and all of those names came
   from reviewed `rtlsrc` rows (round 3: System.RealAddP/RealSubP/RealMulP/RealDivP).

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
| `tpattribute` | compare accuracy rows with a base commit's and require a cause for every change |
| `tpexports` | import a version's probes into a scratch Ghidra project and export tptiers' `FIDHASH.csv` and `FARCALLS.csv` beside each |
| `tptiers` | name TP 6.0's System entries from 7.x by tier |
| `tpcarry` | carry 6.0 (10-23-1990) System names to 6.0 (6-11-1991) where the entry's bytes are equal |
| `tpxmatch` | name 5.5 System entries from 6.0 (10-23-1990) by identical code, at any index; list the hand candidates. For 5.0: from 5.5 (`--names-old-carried`), with 6.0 (10-23-1990) as a check-only reference (`--check-tpl`/`--check-names`/`--check-rtlsrc`) whose disagreeing names leave the entry unnamed |
| `tpunarc` | unpack a disk set's `.ARC` archives with its own `UNPACK.COM` under DOSBox-X, CRC-checked |
| `tprtlnames` | propose names for 7.x System entries past the externals, from the BP7 RTL source |
| `tplabels` | index the code labels of the BP/TP RTL source into a CSV |
| `tpalign` | place the RTL source's labels in a version's compiled Crt segment and System blocks, with a grade per label |
| `tpsrcnames` | turn a version's placed labels into `pending` `rtlsrc` rows for review, with evidence |
| `tpprotos` | prototype rows per FID name (`table`), their validation on the probes (`validate`), and the `.gdt` spec and sidecar (`gdt-spec`, `sidecar`) |
| `tpheldout` | list and stage an install's shipped demo programs (held-out set); list library units |
| `fidimport` | import an EXE into a Ghidra project with seeds and names (MzLastPage first) |
| `fidcollisions` | list the names to keep out of the FidDb (rules 1-4) |
| `fidbuild` | build a .fidb from a Ghidra project of named libraries |
| `fidmatch` | run Function ID with only the given .fidb on an EXE; export matches |
| `fidvalidate` | score one program's matches against its truth names |
| `fidaccuracy` | pool one version's per-program scores into its done-bar result |
| `round1-build` | the whole build and score, all five versions |
| `owmap` | Open Watcom linker map to names CSV (the fixture) |
| `ghidra-headless` | analyzeHeadless with a sandbox-friendly environment; refuses (exit 3) while the prefs register a user FidDb; `--check-prefs` runs only that check |

**Ghidra steps run serially.** `fidimport`, `fidbuild`, `fidmatch` and `ghidra-headless`
share `local/ghidra-home` (Ghidra's settings and cache), so never run two at once.
Headless Ghidra exits 0 even when a script throws: every wrapper judges success by the
script's sentinel line. Exit 3 means "output already exists" in `extract`, `fidimport`,
`fidbuild`, `fidmatch`, `round1-build` and `install-toolchain`: none of them overwrite or
merge.

Tests: `uv run pytest -q` (tests that need Borland input skip when it is absent; the
Ghidra tests are marked `ghidra` and run with `-m ghidra`).
