# A read and a send pair up only when close together (December 2026)

ScoringEngine `2.4.13`.

## What was wrong

PURPOSE_MISMATCH blocks when a secret or key-press read and a send are found in
the same file. A bundler packs a whole extension, its framework included, into
one file. A keyboard shortcut and an unrelated periodic request, or a framework's
form handling and an HTTP client's base64 helper, then share a file by
construction. Reading every packaged script (the next change) turned this into
wrong blocks on a large part of the benign set.

## Change

- Each SAST finding keeps the character range of every match (`spans`), taken
  from Semgrep's start and end offsets. Matches of one rule on one line of one
  file are still one finding; their ranges are collected on it (at most 50).
- A read and a send pair into a block only when they are in the same file and
  within 2,000 characters of each other. A send inside the listener counts.
- Further apart, the gate warns: "… but not in the same part of the code —
  review whether the two are connected".
- A finding with no file or no position still pairs, so reports stored before
  this change keep their verdict until rescanned.

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 1 → 0 | 58 → 59 | 0 → 0 |
| Saved cohort, 96 | 18 → 16 | 73 → 75 | 5 → 5 |

The benign set now has no BLOCK (one package is still refused by the
10,000-file archive limit).

The 2 cohort packages that moved, checked by hand:

| Package | Read | Send | Apart |
|---|---|---|---|
| 1 | UI framework form handling (`FormData`), a `keydown` listener | `setInterval` polling | 45,000+ characters |
| 2 | HTTP client checking for `FormData` | base64 helper in the same client | 8,000+ characters |

Neither is a read that feeds a send. Both stay NEEDS_REVIEW.

## Limit

Distance is not data flow. Code written to keep the read and the send far apart
in one file is reviewed rather than blocked by this pairing.
