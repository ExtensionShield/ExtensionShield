# A list of servers gives Needs review (December 2026)

The severity of one code rule goes from critical to error. No other rule and no
table changes. ScoringEngine stays `2.4.20` and the inventory version stays `7`.
The decision version is `2.13.0`.

## Change

- `c2.infrastructure.server_list` matches a list with two addresses of long host
  names. Ordinary software lists its servers in the same way, so a match now gives
  Needs review and no longer Block.
- The match shows a list and no code that runs. It no longer counts as code loaded
  from outside.
- A list is no request, so the purpose-mismatch gate does not pair it with a read.
  A request beside it still counts.

A saved report keeps the severity its match had. One with two or more scripts keeps
its Block until the extension is scanned again.

## After

The saved scans and the crafted test packages, decided by the old and the new code
from the same Semgrep answers of one live run, and older saved reports opened with
both:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 264 | 0 |
| Crafted test packages | 63 | 1 |
| Older saved reports | 264 | 0 |

The one that moved holds a match of this rule and no other sign of harm. It goes
from Block to Needs review. Everything else stays the same, except the decision
version and the fingerprint of the rule file.

## Limits

A match does not show whether the servers are contacted or what they answer.
