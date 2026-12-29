# The modules of a bundle count as separate files (December 2026)

No scoring, rule or table change. ScoringEngine stays `2.4.20`, the decision
version stays `2.9.0` and the inventory version stays `7`.

## Before

The purpose-mismatch gate pairs a read with a send when both are close together
in the same file. A bundler packs many files into one script, libraries
included. Two files that have nothing to do with each other then stand side by
side in one file, and the gate took them for one part of the code.

## Change

- The scan looks for the modules of a script that webpack packed, and records
  which module holds each match (`bundle_modules`, next to `roles` in the
  coverage of the data-flow run).
- The gate counts two modules of one file as two files. A read and a send in one
  module pair as before.
- Both matches stay in the report in every case.

`core/analyzers/bundle_modules.py` finds the modules. It looks for webpack's
loader, or for the call that hands a table of modules to the loader of another
script, and takes the functions of that table. It does so only when the reading
is certain. When a table holds anything but functions, or when the script can be
read in two ways, the script has no modules and counts as one part, as before.

A report saved before this change has no such record, so it keeps its verdict.
That is why the decision version stays the same.

## After

The saved scans and the crafted test packages, decided by the old and the new
code from the same saved Semgrep answers:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 264 | 0 |
| Crafted test packages | 63 | 0 |

- **Modules.** The 139 saved packages hold 8,467 scripts, and 2,315 of them are
  such bundles. A full JavaScript parser finds the same modules in 2,299. The
  other 16 count as one part here, because the reading is not certain. No script
  has a module too many.
- **Time.** Finding the modules takes 1.3 seconds of processor time for all 139
  packages together, and at most 0.2 seconds for one.
- **Size.** The record adds at most 1 KB to a saved report.

## Limits

- The modules of other bundlers are not recognised. Such a script counts as one
  part, as before.
- The code of a bundle outside its table, such as the entry file of webpack 5,
  belongs to no module. A match there pairs as before.
- A script with more than a million brackets, or with more than a thousand inside
  each other, counts as one part. The largest saved bundle has 348,127, at most
  52 deep.
