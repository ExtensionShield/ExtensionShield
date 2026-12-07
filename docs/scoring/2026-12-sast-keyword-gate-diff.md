# HIGH findings block by rule, not by words (December 2026)

ScoringEngine `2.4.11`.

## What was wrong

The CRITICAL_SAST gate blocks on any CRITICAL finding, and on a HIGH/ERROR
finding that is "dangerous enough". The second test was a keyword search
(`token`, `session`, `login`, `cookie`, `password`, `postMessage`, `eval(`,
`new Function`, ...) over the finding's id, message, category and code snippet.

The snippet is the scanned extension's own code. A "third-party API call"
finding blocked because the matched line named a variable `token`. Any finding
of the plain eval rule blocked through its own message, including the
`new Function("return this")` shim that bundlers emit.

## Change

A HIGH/ERROR finding blocks only when the rule that produced it is one of
`submit_intercept`, `password_input_hooks` or `clipboard_hijack`. These are the
ERROR rules whose own id or message the old keywords were written to reach.
Message and snippet text are no longer read.

`banking.obfuscation.eval_newfunc` no longer blocks on its own. Eval of decoded
text blocks through `c2.exfiltration.decoded_code_execution` (CRITICAL). Other
HIGH findings still lower the security score.

## Verdict diff, offline

Benign set, 60 packages (one refused by the 10,000-file archive limit):

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 3 | 2 |
| NEEDS_REVIEW | 56 | 57 |
| ALLOW | 0 | 0 |

The 2 that remain are blocked by PURPOSE_MISMATCH pairings (secret or keystroke
read plus a send), not by this gate.

Saved cohort, 96 packages:

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 22 | 18 |
| NEEDS_REVIEW | 69 | 73 |
| ALLOW | 5 | 5 |

What the 4 that moved had matched:

| Packages | Old match |
|---:|---|
| 2 | bundler shim `new Function("return this")` |
| 1 | a keyword inside the code snippet of a periodic-request finding |
| 1 | `eval(src)` on a variable in a content script |

The last one is real dynamic evaluation of a value the scan cannot resolve. It
is NEEDS_REVIEW with two other gates warning, and is the one case here where the
old rule had a point.

## Practice models

For the first time one package differs between models: the live policy blocks it
on its score (40) with no blocking gate, and the rule-table model returns
NEEDS_REVIEW. The other 95 cohort packages and all benign packages agree.

## Stored reports

Stored findings carry their rule ids, so a recomputed report follows the new
rule without a rescan.
