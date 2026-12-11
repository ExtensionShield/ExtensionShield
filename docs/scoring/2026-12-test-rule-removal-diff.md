# Test rule removal: before/after verdict record (December 2026)

This is the before/after record ADR 0003 §7 requires for `DECISION_VERSION`
`2.2.4`. ScoringEngine stays `2.3.1` and weights stay `v2` `2.0.0`: no factor or
formula changed.

## What changed

- `test.import_scripts` is removed from the bundled Semgrep rules (37 to 36). It
  was an INFO rule in the `test` category that matched every `importScripts()`.
- `import_scripts` is removed from the PURPOSE_MISMATCH remote-code class. No
  other rule used that suffix, so the class now holds only
  `dynamic_script_loading`, `server_list` and `fallback_loop`.
- Replay withdraws a saved PURPOSE_MISMATCH block only when the saved evidence
  proves the retired rule was its sole cause (ADR 0005 §1.1).

## How it was measured

Both builds were run as the real API (`uvicorn extension_shield.api.main:app`)
against one SQLite database, with no provider keys and outbound requests blocked.
Packages were sent to `POST /api/scan/upload` and reports read from
`GET /api/scan/results/{id}`. Semgrep `1.182.1`, bundled rules only.

1. **Baseline build** (`4fa2837`): upload the 27 saved packages that BLOCK, and
   keep the database.
2. **This change**, same database: read the 27 saved reports back (replay).
3. **This change**: upload the same 27 packages again (fresh scans).

The cohort is the 27 of 96 saved packages that BLOCK at `4fa2837` (13 store
packages, 14 local test uploads). Store packages are not listed by id here; a
block in this record is not a public claim about an extension.

## Result

| | Baseline, fresh | This change, saved report | This change, fresh scan |
|---|---|---|---|
| `bkbeeeffjjeopflfhgeknacdieedcoml` | BLOCK 65, hard gate, PURPOSE_MISMATCH: "Loads and runs code from a remote/external source" | NEEDS_REVIEW 65, decision `2.2.4`, complete replay | NEEDS_REVIEW 65, decision `2.2.4` |
| Other 26 packages | BLOCK | BLOCK, identical | BLOCK, identical |

"Identical" means the same verdict, authority, score, blocking gates and reasons
for each of the 26, in both the saved-report and fresh-scan columns.

The one flip is a browser-protection extension from a major vendor. Its service
worker calls `importScripts()` on files inside its own package, and that was its
only rule match. Its reasons after the change are a sensitive-permission
warning and "SAST coverage was partial: 12 of 13 code units were not analyzed".
It is reviewed, not allowed.

Blocking gates across the other 26: PURPOSE_MISMATCH alone 9, CRITICAL_SAST with
PURPOSE_MISMATCH 9, CRITICAL_SAST alone 1, TOS_VIOLATION alone 7. Authority: 20
hard gate, 6 baseline governance. None changed.

## Saved reports without enough evidence

A copy of the flipped report with its saved signal pack removed was read through
the same endpoint. It **stays BLOCK** (hard gate, replay marked incomplete,
score withheld), because nothing in it shows which rule produced the block.

Such a report is corrected by scanning the package again:

- **Store extension:** set `SCAN_FRESHNESS_CUTOFF` to the deploy time of this
  change. The next `POST /api/scan/trigger` for the extension then rescans it
  instead of serving the saved report. An operator can also send `force: true`
  with the `X-Admin-Rescan-Token` header to rescan one extension at once.
  Since #383 (2026-12-10) a report without a saved signal pack is an older
  report: it is served with its baseline verdict and rescans of it are held,
  so only the admin-token request rescans it.
- **Uploaded package:** upload it again.

Production reports were not inspected for this record, so how many saved rows
lack a signal pack is unknown.

## Regression tests

`tests/workflow/test_retired_test_rule.py`: the bundled rules hold no `test.`
rule; the gate ignores the retired rule id, bare or path-prefixed, and still
blocks on `dynamic_script_loading`; a saved block from the retired rule is
withdrawn on replay and matches a control report; a saved block stays when a
valid remote-code finding exists, when the saved gate has another reason, or when
no findings were saved.

## Rollback

Revert the change. That restores the false BLOCK and cannot produce an ALLOW.
