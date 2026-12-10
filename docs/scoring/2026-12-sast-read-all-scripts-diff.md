# The scan reads every packaged script (December 2026)

ScoringEngine `2.4.17`.

## What was wrong

The SAST analyzer read only the background and content scripts named in the
manifest, and then skipped files by folder name (`lib`, `dist`, `assets`),
by file name (`*.min.js`, `*.chunk.js`, library names) and over 500 KB.
Popup, options, side-panel and offscreen pages run with the same extension
privileges and were never read.

On the 59 benign packages this left 272 of 6,963 code files (4%) reaching
Semgrep. Coverage could almost never be complete, so almost nothing could be
cleared, and a package could keep its code out of the scan by naming a file
`vendor.min.js`.

Semgrep also skipped two kinds of file on its own, without reporting them:
targets over 1 MB, and any target named `*.min.js`.

## Change

- Every `.js`, `.mjs` and `.cjs` file in the package is scanned, together with
  the scripts the manifest declares. A path declared as `./js/a.js` and packaged
  as `js/a.js` is one file.
- Files are skipped only above 20 MB (`sast_max_file_size_kb`). A skipped file
  counts as not analyzed.
- Semgrep runs with `--max-target-bytes 0`.
- A `*.min.js` target is passed to Semgrep through a symlink with a plain name,
  and its findings are reported under the real path.
- The batch timeout grows with the bytes scanned.

The earlier changes this depends on: per-file Semgrep warnings (#341), the slow
rules (#342), read-and-send distance (#343), the clipboard rule (#344), what
counts as a send (#345) and one count per rule (#346).

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 59 → 58 | 0 → 1 |
| Saved cohort, 96 | 15 → 15 | 76 → 70 | 5 → 11 |

No package entered or left BLOCK. No scan failed. One benign package is still
refused by the 10,000-file archive limit. The current model and both practice
models agree on every package.

| Coverage with no gap | Before | After |
|---|---|---|
| Benign, 60 | 3 | 13 |
| Saved cohort, 96 | 26 | 56 |

Scores changed on 45 cohort packages (−15 to +35) and 25 benign packages
(−16 to +28): down where the newly read files hold findings, up where coverage
is now complete and the coverage cap no longer applies.

The 7 packages that moved to ALLOW are two copies of the minimal benign fixture
and 5 store packages. The 5 were checked by hand: each has two or three scripts
(under 13 KB in total), every script was read, and there is no finding and no
gate.

## Cost

| Set | Total scan time before | After | Slowest package |
|---|---|---|---|
| Benign, 60 | 173 s | 737 s | 86 s |
| Saved cohort, 96 | 155 s | 517 s | 42 s |

Measured on one laptop, offline.

## Limit

Code inside HTML files, WebAssembly and code fetched at run time is still not
read; the code inventory counts those as not analyzed. Files over 20 MB are not
read.
