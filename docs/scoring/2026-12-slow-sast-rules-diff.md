# Two Semgrep rules rewritten so they finish on large files (December 2026)

No scoring change. ScoringEngine stays `2.4.12`.

## What was wrong

`suspicious.random_domain_pattern` was `pattern: $URL` with a regex on the
metavariable. Semgrep binds `$URL` to every expression in the file and tests the
regex against each, so the rule hit the per-rule time limit on bundles of a few
hundred kilobytes.

`c2.infrastructure.server_list` was `[..., $URL1, ..., $URL2, ...]`, which tries
every pair of elements and timed out on long arrays. One scan of five files
took 78 seconds because of it and 1 second without.

A side effect of the metavariable form: the regex was tested against the
expression text, which for a quoted string starts with the quote. Both rules
therefore matched only inside template literals and never on an ordinary
`"https://..."` string.

## Change

Both are text rules (`pattern-regex`) with the same URL shapes.

- They now match in any kind of string.
- In `random_domain_pattern` the host part stops at a quote, slash or space, so
  a match stays inside one URL.
- `<extension id>.chromiumapp.org`, the chrome.identity redirect address of the
  extension itself, is excluded from both. Without that, one benign extension
  was blocked in the first trial.

## Verdict diff, offline

| Set | Verdicts | Scores | Scan time | Files newly finished |
|---|---|---|---|---:|
| Saved cohort, 96 | unchanged (18 / 73 / 5) | unchanged | 202 s → 139 s | 2 |
| Benign, 60 | unchanged (1 / 58 / 0) | unchanged | 266 s → 167 s | 2 |

No gate changed. The rules fire on more string forms than before, and on these
156 packages that produced no new finding that moved a verdict or a score.
