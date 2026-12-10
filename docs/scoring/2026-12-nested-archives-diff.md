# Archives inside a package are unaccounted code (December 2026)

Code inventory `4`, ScoringEngine `2.4.5`. Implements ADR 0005 §1.3 for a new
case. No gate, threshold or weight changes.

## What was wrong

The inventory listed `.js`, `.mjs`, `.cjs` and `.wasm` files and the code in HTML.
A ZIP or other archive packed inside the extension was not listed and not opened,
so a package could carry code in it and still report complete coverage, which is
what ALLOW relies on.

## Change

Every packaged file is checked by its leading bytes for ZIP, CRX, gzip, bzip2, xz,
7z, RAR and tar, whatever the file is called. A match is recorded as
`<path>: <kind> archive not opened` and counted as unaccounted code. Coverage is
then partial and the verdict cannot be ALLOW.

The archive is not extracted. Opening it would mean scanning content with its own
size, depth and path risks; that can come later as a separate change. Until then
the scan says plainly that it did not look.

The coverage record gains `nested_archives`.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict, gate or score changes. None of the 9,856 files in the cohort is an
archive, which also means the check raised no false alarm on fonts, images, maps
or WebAssembly. The behaviour is covered by tests: a clean package is allowed, and
the same package with an archive inside is sent to review.

## Stored reports

As with inventory v3, coverage recorded by an older inventory is not trusted. A
stored ALLOW measured with inventory 3 reads as NEEDS_REVIEW until the extension
is scanned again, and the allow floor in the scan history rises to 4 on the first
scan after deploy. Stored BLOCK and NEEDS_REVIEW verdicts keep their verdict.

Never lower `CODE_INVENTORY_VERSION` to roll back (ADR 0005 §1.4).
`tests/test_coverage_floor.py` is the acceptance test for a rollback build.
