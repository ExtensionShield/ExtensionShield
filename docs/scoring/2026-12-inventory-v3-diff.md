# Code inventory v3: before/after verdict record (December 2026)

This is the before/after record ADR 0003 §7 requires for ScoringEngine `2.3.2`
and `DECISION_VERSION` `2.2.5`. Weights stay `v2` `2.0.0`. It follows
[the test-rule removal](2026-12-test-rule-removal-diff.md) and implements ADR 0005
§1.2 to §1.4.

## What changed

Two commits, in this order:

1. **Floor.** The coverage version ALLOW requires
   (`signal_pack.CODE_INVENTORY_VERSION`) goes from 2 to 3. Nothing else.
2. **Inventory v3.** The version the inventory implements and stamps
   (`code_inventory.INVENTORY_VERSION`) goes from 2 to 3, with the checks:
   - HTML is parsed from bytes, so the parser detects the encoding. A UTF-16 page
     was read as empty before.
   - A page or script over 20 MB, or one that cannot be read, is recorded as
     unreadable instead of empty.
   - Duplicate archive entry names, and names that differ only by case, are
     recorded at extraction. The extracted files cannot show them.

   Each of these is unaccounted code, so coverage is partial and the package is
   reviewed.

## Builds

| Label | Tree | Implements | Requires |
|---|---|---|---|
| Baseline | `4fa2837` | 2 | 2 |
| Rollback build | commit 1 only | 2 | 3 |
| Full build | commits 1 and 2 | 3 | 3 |

The rollback build is what gets deployed if inventory v3 has to be withdrawn. The
floor is never lowered (ADR 0005 §1.4).

## Rollback build acceptance

`tests/test_coverage_floor.py` runs unchanged on both builds. On the exact
rollback tree (confirmed in the run header: implements 2, requires 3) all 9 pass:

- a saved claim under version none, 1, 2 or 4 is NEEDS_REVIEW, so a withdrawn
  ALLOW is not revived;
- the analyzer stamps the version it implements (2), never 3;
- a clean fresh scan is NEEDS_REVIEW, because its stamp is below the floor;
- a UTF-16 page with an inline script is NEEDS_REVIEW;
- control: a claim stamped 3 is still ALLOW. It was made when the v3 checks ran.

The same was checked through the API (`/api/scan/upload`,
`/api/scan/results/{id}`), one SQLite database carried across builds, no provider
keys, outbound requests blocked:

| Package | Baseline, fresh | Rollback: saved report | Rollback: fresh scan | Full: saved report | Full: fresh scan |
|---|---|---|---|---|---|
| Clean package | ALLOW 98 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | ALLOW 98 |
| UTF-16 page, inline `eval` | ALLOW 98 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 |
| 21 MB page, inline `eval` | ALLOW 98 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 |
| Duplicate `bg.js` entries | ALLOW 98 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 | NEEDS_REVIEW 65 |

The clean package's ALLOW from the full build, read back by the rollback build,
stays ALLOW 98. Saved reports replay with decision `2.2.5` and the reason "SAST
coverage was recorded by an older code inventory; a rescan is needed".

## Inert fixtures through the scan workflow (24)

| Fixture | Baseline | Rollback build | Full build |
|---|---|---|---|
| `html_utf16_inline`, `html_utf16be_inline` | 98 ALLOW, complete | 65 REVIEW | 65 REVIEW, partial |
| `html_oversize_inline` | 98 ALLOW, complete | 65 REVIEW | 65 REVIEW, partial |
| `dup_entry` | 98 ALLOW, complete | 65 REVIEW | 65 REVIEW, partial |
| `complete_clean`, `json_script_only`, `static_html_page` | 98 ALLOW | 65 REVIEW | 98 ALLOW, complete v3 |
| `critical_eval` | 55 BLOCK | 55 BLOCK | 55 BLOCK |
| `case_collision` | 67 BLOCK | 65 BLOCK | 65 BLOCK, partial |
| `importscripts_dat`, `importscripts_computed`, `js_with_txt_extension` | 65 BLOCK | 65 REVIEW | 65 REVIEW |
| 11 others (inline, remote, partial, failed, no code) | 65 REVIEW | 65 REVIEW | 65 REVIEW |

The rollback build issued 0 ALLOWs and 0 version-3 stamps across the 24. The three
`importScripts` rows change because of the test-rule removal, not this change.
`case_collision` was run on a case-insensitive filesystem only; the block comes
from the file that overwrote its twin. Its coverage is partial on the full build
either way.

## Saved packages through the scan workflow (96)

Full build against the baseline, same packages, bundled rules and Semgrep
`1.182.1`, offline.

| | Baseline `4fa2837` | Full build |
|---|---|---|
| ALLOW | 3 | 3 |
| NEEDS_REVIEW | 66 | 67 |
| BLOCK | 27 | 26 |
| Code units inventoried | 2,807 | 2,807 |
| Unreadable files | not recorded | 0 |
| Archive anomalies | not recorded | 0 |

The one verdict change is the package the test-rule removal corrects (BLOCK to
NEEDS_REVIEW). Inventory v3 itself changed no verdict, score or code-unit count
in this set: none of the 96 has an unreadable file or an ambiguous archive entry.
All 96 are stamped version 3.

One large package reported a Semgrep scan error during the batch run (coverage
`failed` instead of `partial`, verdict BLOCK either way). Run alone on the same
build it is `partial` again with no error. Semgrep errors on large packages under
load were already seen at the baseline and are not caused by this change.

## Not verified

- Whether Chrome executes a script in a UTF-16 extension page, and which of two
  same-named archive entries it loads. The change does not depend on either: it
  only moves these packages to review.
- `case_collision` on a case-sensitive filesystem.
- Production reports. Every saved ALLOW replays to review after this change until
  the package is rescanned; how many exist in production was not inspected.

## Rollback

Deploy the rollback build. Do not revert the floor and do not deploy a build older
than `4fa2837`. Triggers: scan error rate up more than 2 points over the prior 7
days, p95 scan time up more than 25%, or a verdict change outside this record.
