# A Semgrep warning about one file no longer fails the scan (December 2026)

No scoring change. ScoringEngine stays `2.4.12`.

## What was wrong

Semgrep reports a rule timeout or a partial parse as a warning that names the
file. Any entry in its error list marked the whole scan as failed ("SAST scan
failed or was incomplete"), including the files it had read completely. Whether
a rule times out depends on machine load, so the same package could read
"failed" in one run and "partial" in the next.

## Change

A warning that names a requested file marks that file as not analyzed. Its
findings are kept, the file is listed with the reason, and coverage is
`partial`. An error that is not a warning, or that names no requested file,
still fails the scan.

## Verdict diff, offline

| Set | Verdicts | Scores | Coverage "failed" | Coverage "partial" |
|---|---|---|---|---|
| Saved cohort, 96 | unchanged (18 / 73 / 5) | unchanged | 4 → 0 | 45 → 49 |
| Benign, 60 | unchanged (1 / 58 / 0) | unchanged | 6 → 0 | 35 → 41 |

A partial scan cannot be allowed, so no package gains a verdict from this. The
report now says which file was not finished instead of that the scan failed.

## Why now

Scanning every packaged script (the next change) hands Semgrep large bundles on
which two rules time out. Without this, 48 of the 59 benign scans read "failed".
