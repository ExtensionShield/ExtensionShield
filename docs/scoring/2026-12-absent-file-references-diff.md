# A name for a file the package does not contain is not missing code (December 2026)

ScoringEngine `2.4.18`. Code inventory `5`.

## What was wrong

The code inventory counted every script reference it could not match to a
packaged file as unaccounted code, which keeps coverage partial and so blocks
ALLOW. That included references to files that are simply not in the package: a
bundler's internal module path, a JSDoc `import('./types')` in a comment, a
`<script src>` left over from a build. Nothing can load from such a name.

On the 59 benign packages there were 553 of these. After the change 497 are
absent, in 13 packages; the rest resolve to a packaged file.

## Change

- A reference from a page or a script to a file that is not in the package is
  recorded as `absent` and is not counted as code. It is reported in the
  coverage record as `absent_references`.
- If any packaged script registers a service worker `fetch` handler, the
  references stay unaccounted: that handler can answer a request for a file the
  package lacks.
- A path that climbs above the package root is resolved from the root, as the
  browser resolves it. If the file is there, it is counted as code.
- The folder a path is resolved against is a guess for workers and injected
  files. So a missing path whose file name exists elsewhere in the package
  counts that file as code instead of being dropped.
- A script the manifest declares but the package lacks stays unaccounted.

Still unaccounted, unchanged: paths built at run time, bare module names,
`data:` and `blob:` scripts, remote scripts, inline code, unreadable files and
nested archives.

`INVENTORY_VERSION` and `CODE_INVENTORY_VERSION` move from 4 to 5. The inventory
can now count files it did not count before, so an ALLOW stored under version 4
is not current until the package is rescanned (ADR 0005 §1.4).

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 58 → 57 | 1 → 2 |
| Saved cohort, 96 | 15 → 15 | 70 → 69 | 11 → 12 |

No package entered or left BLOCK. The three models agree on every package.

The 2 packages that moved to ALLOW, checked by hand:

| Package | Absent reference | Scripts | Findings | Gates |
|---|---|---|---|---|
| Benign | `import('./components.js')` in a JSDoc comment | 1 | 0 | 0 |
| Cohort | `import('./types')` in JSDoc comments, 3 files | 14 | 0 | 0 |

Neither has a fetch handler.

One benign package showed 83 → 65 in the full run: Semgrep did not finish 2 of
its 58 files while the machine was loaded. Scanned on its own on this branch it
is 83 with complete coverage, as before. Its inventory is unchanged by this
change. Three other packages moved by 1 to 3 points for the same reason.

## Limit

This frees few packages. On the benign set 39 of 59 packages build a script
path at run time (1,028 references), and those stay unaccounted. A package that
hides a `fetch` handler behind obfuscation is not recognised as having one; its
handler code is still scanned by the SAST rules.
