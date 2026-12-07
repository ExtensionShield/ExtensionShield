# A clipboard read alone no longer blocks (December 2026)

ScoringEngine `2.4.14`.

## What was wrong

CRITICAL_SAST blocked on any finding from `credential.theft.clipboard_hijack`.
The rule matches a clipboard read (`navigator.clipboard.readText()`,
`navigator.clipboard.read()`, `execCommand('paste')`). It does not see whether
the content is replaced or sent. Password managers and paste buttons read the
clipboard, usually from a popup or offscreen page.

With only the manifest's background and content scripts scanned, the rule
rarely fired. Reading every packaged script (a later change) blocked two
packages of the benign set and three of the cohort on this rule alone.

## Change

`clipboard_hijack` is removed from `HIGH_BLOCKING_SAST_BEHAVIORS`. The finding
still lowers the SAST score. PURPOSE_MISMATCH is unchanged: it still blocks the
same rule when the evidence is readable (a real line and snippet) or
corroborated by another concrete signal.

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 59 → 59 | 0 → 0 |
| Saved cohort, 96 | 16 → 16 | 75 → 75 | 5 → 5 |

No verdict and no score changed on either set with today's scan scope. The
clipboard fixture in the cohort stays NEEDS_REVIEW.

## Limit

A clipboard read in minified code with nothing else found is reviewed, not
blocked.
